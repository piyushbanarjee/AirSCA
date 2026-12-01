"""Offline loopback guard.

AirSCA is an air-gapped tool. With ``OFFLINE_MODE=1`` this module monkey-patches the socket
layer so that any outbound TCP/UDP connection to an address that is not loopback raises
:class:`OfflineGuardError` before a packet leaves the process. Loopback addresses
(``127.0.0.0/8``, ``::1``, ``localhost``), the unspecified address, UNIX-domain / filesystem
paths and non-IP address families stay usable, which is everything the application actually
needs: PostgreSQL and Ollama both live on loopback.

The patch is installed once per process and is idempotent.
"""

from __future__ import annotations

import ipaddress
import os
import socket
from typing import Any, Callable

from core.config import get_settings

__all__ = [
    "OfflineGuardError",
    "ALLOWED_HOSTS",
    "install_offline_guard",
    "is_installed",
    "guard_status",
    "is_address_allowed",
]


class OfflineGuardError(OSError):
    """Raised when a non-loopback connection is attempted while offline mode is active."""


#: Human-readable description of what the guard permits (surfaced by ``GET /api/health``).
ALLOWED_HOSTS: tuple[str, ...] = (
    "127.0.0.0/8",
    "::1",
    "localhost",
    "0.0.0.0",
    "AF_UNIX / local IPC",
)

_IP_FAMILIES = (socket.AF_INET, socket.AF_INET6)

_installed = False
_original_create_connection: Callable[..., socket.socket] | None = None
_original_connect: Callable[..., Any] | None = None
_original_connect_ex: Callable[..., Any] | None = None
_original_sendto: Callable[..., Any] | None = None
_original_sendmsg: Callable[..., Any] | None = None


def _host_allowed(host: Any) -> bool:
    """Return ``True`` when *host* is a loopback (or otherwise local) destination."""
    if host is None:
        return True
    if isinstance(host, bytes):
        try:
            host = host.decode("utf-8", "strict")
        except UnicodeDecodeError:
            return False
    if not isinstance(host, str):
        return False

    candidate = host.strip()
    if not candidate:
        # Unspecified host: used for binding, never for reaching a remote peer.
        return True
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    # Strip an IPv6 scope/zone id such as fe80::1%eth0.
    candidate = candidate.split("%", 1)[0]

    lowered = candidate.lower()
    if lowered in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"):
        return True
    if lowered.endswith(".localhost"):
        return True

    # IPv4-mapped / IPv4-compatible IPv6 forms of loopback.
    for prefix in ("::ffff:", "::"):
        if lowered.startswith(prefix) and lowered.count(":") <= 3:
            tail = candidate[len(prefix):]
            if tail.count(".") == 3:
                candidate = tail
                break

    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        # Not an IP literal and not a known loopback name: a hostname would have to be
        # resolved off-box, so refuse it.
        return False
    return bool(address.is_loopback or address.is_unspecified)


def is_address_allowed(address: Any, family: int | None = None) -> bool:
    """Return ``True`` when *address* may be connected to under the guard.

    ``address`` is whatever the socket API was handed: an ``(host, port)`` tuple, an
    ``(host, port, flowinfo, scope_id)`` tuple, a filesystem path for ``AF_UNIX``, or an
    opaque object for an exotic address family.
    """
    if family is not None and family not in _IP_FAMILIES:
        return True
    if isinstance(address, (str, bytes, os.PathLike)):
        # AF_UNIX socket path / abstract namespace: local IPC.
        return True
    if not isinstance(address, tuple) or not address:
        # Unknown shape (AF_NETLINK, AF_BLUETOOTH, ...). Not an IP destination.
        return True
    return _host_allowed(address[0])


def _describe(address: Any) -> str:
    if isinstance(address, tuple) and address:
        host = address[0]
        port = address[1] if len(address) > 1 else "?"
        return f"{host}:{port}"
    return repr(address)


def _reject(address: Any) -> "OfflineGuardError":
    return OfflineGuardError(
        "AirSCA offline guard: refused non-loopback connection to "
        f"{_describe(address)}. Only {', '.join(ALLOWED_HOSTS)} are permitted while "
        "OFFLINE_MODE is enabled."
    )


def install_offline_guard(force: bool = False) -> bool:
    """Install the loopback-only socket guard.

    Returns ``True`` when the guard is active after the call. When ``OFFLINE_MODE`` is
    disabled the guard is not installed unless *force* is set. Safe to call repeatedly.
    """
    global _installed, _original_create_connection, _original_connect, _original_connect_ex
    global _original_sendto, _original_sendmsg

    if _installed:
        return True
    if not force and not get_settings().OFFLINE_MODE:
        return False

    _original_create_connection = socket.create_connection
    _original_connect = socket.socket.connect
    _original_connect_ex = socket.socket.connect_ex
    _original_sendto = socket.socket.sendto
    _original_sendmsg = getattr(socket.socket, "sendmsg", None)

    original_sendto = _original_sendto
    original_sendmsg = _original_sendmsg

    def guarded_sendto(self: socket.socket, data: Any, *args: Any) -> Any:
        # sendto(data, address) or sendto(data, flags, address): address is last.
        address = args[-1] if args else None
        if address is not None and not is_address_allowed(
            address, getattr(self, "family", None)
        ):
            raise _reject(address)
        return original_sendto(self, data, *args)

    def guarded_sendmsg(self: socket.socket, *args: Any) -> Any:
        # sendmsg(buffers[, ancdata[, flags[, address]]]): address is the 4th argument.
        address = args[3] if len(args) > 3 else None
        if address is not None and not is_address_allowed(
            address, getattr(self, "family", None)
        ):
            raise _reject(address)
        return original_sendmsg(self, *args)  # type: ignore[misc]

    original_create_connection = _original_create_connection
    original_connect = _original_connect
    original_connect_ex = _original_connect_ex

    def guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> socket.socket:
        if not is_address_allowed(address):
            raise _reject(address)
        return original_create_connection(address, *args, **kwargs)

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        if not is_address_allowed(address, getattr(self, "family", None)):
            raise _reject(address)
        return original_connect(self, address)

    def guarded_connect_ex(self: socket.socket, address: Any) -> Any:
        if not is_address_allowed(address, getattr(self, "family", None)):
            raise _reject(address)
        return original_connect_ex(self, address)

    guarded_create_connection.__doc__ = original_create_connection.__doc__
    guarded_connect.__doc__ = original_connect.__doc__
    guarded_connect_ex.__doc__ = original_connect_ex.__doc__

    socket.create_connection = guarded_create_connection  # type: ignore[assignment]
    socket.socket.connect = guarded_connect  # type: ignore[assignment]
    socket.socket.connect_ex = guarded_connect_ex  # type: ignore[assignment]
    socket.socket.sendto = guarded_sendto  # type: ignore[assignment]
    if original_sendmsg is not None:
        socket.socket.sendmsg = guarded_sendmsg  # type: ignore[assignment]

    _installed = True
    return True


def is_installed() -> bool:
    """Return ``True`` when the guard is currently patched into the socket module."""
    return _installed


def guard_status() -> dict[str, Any]:
    """Guard state for ``GET /api/health``."""
    return {
        "installed": _installed,
        "offline_mode": bool(get_settings().OFFLINE_MODE),
        "allowed": list(ALLOWED_HOSTS),
        "covers": ["tcp-connect", "udp-sendto", "udp-sendmsg"],
    }
