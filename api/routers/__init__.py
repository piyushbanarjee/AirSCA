"""HTTP routers, one module per resource group.

The helpers that every router needs - the audit writer, pagination clamping and UUID
coercion - live here so the route modules stay about their own resource and so an audit row
is written exactly the same way everywhere.
"""

from __future__ import annotations

import uuid
from typing import Any, Optional

from sqlalchemy.orm import Session

from db.models import AuditLog, User

__all__ = [
    "APP_NAME",
    "APP_VERSION",
    "DEFAULT_PAGE_SIZE",
    "MAX_PAGE_SIZE",
    "as_uuid",
    "clamp_limit",
    "write_audit",
]

#: Reported by ``GET /api/health`` and used as the OpenAPI title/version.
APP_NAME = "AirSCA"
APP_VERSION = "1.0.0"

#: Pagination defaults shared by every list endpoint.
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200

#: ``audit_log.detail`` is free text but a runaway payload is pointless noise.
MAX_AUDIT_DETAIL_CHARS = 2000
MAX_AUDIT_REF_CHARS = 512


def as_uuid(value: Any) -> Optional[uuid.UUID]:
    """Coerce *value* to :class:`uuid.UUID`, returning ``None`` when it is not one."""
    if isinstance(value, uuid.UUID):
        return value
    if value is None:
        return None
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def clamp_limit(
    limit: Optional[int],
    default: int = DEFAULT_PAGE_SIZE,
    maximum: int = MAX_PAGE_SIZE,
) -> int:
    """Clamp a requested page size into ``1..maximum``."""
    if limit is None:
        return default
    try:
        value = int(limit)
    except (TypeError, ValueError):
        return default
    if value < 1:
        return 1
    return min(value, maximum)


def write_audit(
    db: Session,
    action: str,
    detail: str = "",
    ref: Optional[str] = None,
    user: Optional[User] = None,
    *,
    commit: bool = False,
) -> AuditLog:
    """Append one row to ``audit_log``.

    Every mutating route calls this. *user* may be ``None`` for an anonymous action such as
    a failed login attempt. With ``commit=True`` the row is committed immediately, which is
    what the auth router needs so a rejected login is still recorded.
    """
    entry = AuditLog(
        user_id=getattr(user, "id", None),
        action=str(action)[:128],
        detail=str(detail or "")[:MAX_AUDIT_DETAIL_CHARS],
        ref=str(ref)[:MAX_AUDIT_REF_CHARS] if ref else None,
    )
    db.add(entry)
    if commit:
        db.commit()
    else:
        db.flush()
    return entry
