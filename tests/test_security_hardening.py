"""Tests for the API security hardening: body caps, login throttling, health split,
generic 500s, the UDP offline guard and the JWT secret warning."""

from __future__ import annotations

import logging
import socket
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from api import main as api_main
from api.routers import auth as auth_router
from core.offline_guard import OfflineGuardError, guard_status, install_offline_guard
from tests.conftest import QA_PASSWORD


@pytest.fixture(autouse=True)
def _reset_throttle() -> Iterator[None]:
    auth_router.throttle.reset()
    yield
    auth_router.throttle.reset()


def _login(client: TestClient, password: str, username: str = "qa_viewer"):
    return client.post("/api/auth/login", json={"username": username, "password": password})


# --- S1 body caps ----------------------------------------------------------------------


def test_s1_declared_oversize_body_is_rejected_with_413(client: TestClient, seeded: None) -> None:
    response = client.post(
        "/api/auth/login",
        content=b"x" * (1024 * 1024 + 1),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["error"] == "RequestTooLarge"


def test_s1_chunked_body_without_content_length_is_capped(
    client: TestClient, seeded: None
) -> None:
    def chunks() -> Iterator[bytes]:
        for _ in range(20):
            yield b"y" * 65536  # 1.25 MiB in total, never declared

    response = client.post(
        "/api/auth/login", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413


def test_s1_normal_login_body_still_works(client: TestClient, seeded: None) -> None:
    assert _login(client, QA_PASSWORD).status_code == 200


# --- S3 login throttling ---------------------------------------------------------------


def test_s3_five_failures_lock_the_account_with_429_and_retry_after(
    client: TestClient, seeded: None
) -> None:
    for _ in range(5):
        assert _login(client, "wrong-password").status_code == 401
    locked = _login(client, QA_PASSWORD)  # correct password, but locked: no oracle
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) > 0
    assert "try again" in locked.json()["detail"]


def test_s3_lockout_expires(client: TestClient, seeded: None, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(auth_router, "_now", lambda: clock[0])
    for _ in range(5):
        _login(client, "wrong-password")
    assert _login(client, QA_PASSWORD).status_code == 429
    clock[0] += 901
    assert _login(client, QA_PASSWORD).status_code == 200


def test_s3_success_clears_failures_and_other_users_are_unaffected(
    client: TestClient, seeded: None
) -> None:
    for _ in range(4):
        _login(client, "wrong-password")
    assert _login(client, QA_PASSWORD).status_code == 200  # resets the counter
    for _ in range(4):
        _login(client, "wrong-password")
    assert _login(client, QA_PASSWORD).status_code == 200
    for _ in range(5):
        _login(client, "wrong-password", username="qa_analyst")
    assert _login(client, QA_PASSWORD).status_code == 200  # qa_viewer not locked


# --- S2 health split -------------------------------------------------------------------


def test_s2_anonymous_health_is_minimal(client: TestClient) -> None:
    body = client.get("/api/health").json()
    assert body["detail_level"] == "public"
    assert body["database"] is None and body["catalog"] is None and body["ollama"] is None
    assert body["offline_guard"]["installed"] is True
    assert "max_upload_bytes" in body["limits"]
    assert "postgresql" not in str(body).lower()


def test_s2_authenticated_health_is_full(client: TestClient, viewer_token: str) -> None:
    body = client.get("/api/health", headers={"Authorization": f"Bearer {viewer_token}"}).json()
    assert body["detail_level"] == "full"
    assert body["database"]["ok"] is True
    assert body["catalog"] is not None and body["ollama"] is not None


def test_s2_bad_token_does_not_break_health(client: TestClient) -> None:
    response = client.get("/api/health", headers={"Authorization": "Bearer not-a-token"})
    assert response.status_code == 200
    assert response.json()["detail_level"] == "public"


# --- S6 generic 500 --------------------------------------------------------------------


def test_s6_unhandled_error_hides_the_exception_text(client: TestClient) -> None:
    @api_main.app.get("/api/_boom_for_tests", include_in_schema=False)
    def boom() -> None:
        raise RuntimeError("SELECT secret FROM users /etc/passwd")

    try:
        quiet = TestClient(api_main.app, raise_server_exceptions=False)
        response = quiet.get("/api/_boom_for_tests")
    finally:
        api_main.app.router.routes[:] = [
            r for r in api_main.app.router.routes if getattr(r, "path", "") != "/api/_boom_for_tests"
        ]
    assert response.status_code == 500
    body = response.json()
    assert body["error"] == "InternalServerError"
    assert "reference" in body["detail"]
    assert "SELECT" not in response.text and "passwd" not in response.text


# --- S7 UDP guard ----------------------------------------------------------------------


def test_s7_udp_sendto_and_sendmsg_to_remote_hosts_are_refused() -> None:
    install_offline_guard(force=True)
    assert "udp-sendto" in guard_status()["covers"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        with pytest.raises(OfflineGuardError):
            sock.sendto(b"x", ("8.8.8.8", 53))
        with pytest.raises(OfflineGuardError):
            sock.sendto(b"x", 0, ("8.8.8.8", 53))
        if hasattr(sock, "sendmsg"):
            with pytest.raises(OfflineGuardError):
                sock.sendmsg([b"x"], [], 0, ("8.8.8.8", 53))


def test_s7_udp_to_loopback_is_allowed() -> None:
    install_offline_guard(force=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        port = receiver.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"ping", ("127.0.0.1", port))
        receiver.settimeout(2)
        assert receiver.recvfrom(16)[0] == b"ping"


# --- S4 JWT secret warning -------------------------------------------------------------


@pytest.mark.parametrize(
    ("secret", "expect_warning"),
    [
        ("change-me-this-is-not-a-secret", True),
        ("short-secret", True),
        ("x" * 48, False),
    ],
)
def test_s4_startup_warns_about_weak_jwt_secret(
    secret: str,
    expect_warning: bool,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    isolated_db: object,
) -> None:
    import asyncio

    from core.config import get_settings

    monkeypatch.setenv("JWT_SECRET", secret)
    get_settings.cache_clear()
    with caplog.at_level(logging.WARNING, logger="airsca"):
        async def run() -> None:
            async with api_main.lifespan(api_main.app):
                pass

        asyncio.run(run())
    warned = any("JWT_SECRET" in record.getMessage() for record in caplog.records)
    assert warned is expect_warning
    assert secret not in caplog.text
