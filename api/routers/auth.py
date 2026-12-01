"""Authentication route: ``POST /api/auth/login``.

The body may arrive as JSON or form-encoded; the content type is sniffed so the SPA and a
plain ``curl -d`` both work. Successful and rejected attempts are both audited.
"""

from __future__ import annotations

import json
import threading
import time
from urllib.parse import parse_qsl

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.routers import write_audit
from core.config import get_settings
from core.security import create_access_token, verify_password
from db.models import User
from db.session import get_db

__all__ = ["router", "LoginRequest", "TokenResponse", "LoginThrottle", "throttle"]

router = APIRouter(prefix="/api/auth", tags=["auth"])

_JSON_TYPES = ("application/json", "text/json", "application/problem+json")
_FORM_TYPES = ("application/x-www-form-urlencoded", "multipart/form-data")

#: Time source; tests patch it to move the clock.
_now = time.monotonic

_MAX_THROTTLE_KEYS = 10_000


class LoginThrottle:
    """Per-process failed-login counter keyed by ``username|client``.

    ``LOGIN_MAX_FAILURES`` failures inside ``LOGIN_WINDOW_SECONDS`` lock the key for
    ``LOGIN_LOCKOUT_SECONDS``. State is in memory, so it is per server process.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    @staticmethod
    def key(username: str, client: str) -> str:
        return f"{username.lower()}|{client}"

    def retry_after(self, key: str) -> int:
        """Seconds until *key* may try again; ``0`` when it is not locked."""
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return 0
            remaining = until - _now()
            if remaining <= 0:
                del self._locked_until[key]
                self._failures.pop(key, None)
                return 0
            return int(remaining) + 1

    def record_failure(self, key: str) -> None:
        settings = get_settings()
        now = _now()
        with self._lock:
            if len(self._failures) >= _MAX_THROTTLE_KEYS and key not in self._failures:
                self._purge(now)
            stamps = [
                stamp
                for stamp in self._failures.get(key, [])
                if now - stamp < settings.LOGIN_WINDOW_SECONDS
            ]
            stamps.append(now)
            self._failures[key] = stamps
            if len(stamps) >= settings.LOGIN_MAX_FAILURES:
                self._locked_until[key] = now + settings.LOGIN_LOCKOUT_SECONDS

    def record_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()
            self._locked_until.clear()

    def _purge(self, now: float) -> None:
        for key in [k for k, until in self._locked_until.items() if until <= now]:
            del self._locked_until[key]
            self._failures.pop(key, None)
        if len(self._failures) >= _MAX_THROTTLE_KEYS:
            oldest = min(self._failures, key=lambda k: self._failures[k][-1])
            del self._failures[oldest]
            self._locked_until.pop(oldest, None)


throttle = LoginThrottle()

class LoginRequest(BaseModel):
    """Credentials submitted by the operator."""

    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    """A minted access token plus the identity it carries."""

    access_token: str
    token_type: str = "bearer"
    role: str
    username: str
    expires_at: str
    expires_in: int


def _invalid_body(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=detail)


async def login_credentials(request: Request) -> LoginRequest:
    """Read credentials from a JSON or form-encoded body.

    This dependency is the only ``async`` part of the login path: it awaits the request
    body so the route handler itself can stay a plain ``def`` and run in the threadpool
    with its database session.
    """
    content_type = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    payload: dict[str, object] = {}

    if content_type in _JSON_TYPES:
        raw = await request.body()
        try:
            decoded = json.loads(raw or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise _invalid_body(f"the request body is not valid JSON: {exc}") from None
        if not isinstance(decoded, dict):
            raise _invalid_body("the JSON body must be an object with username and password")
        payload = decoded
    elif content_type in _FORM_TYPES:
        async with request.form() as form:
            payload = {key: value for key, value in form.items() if isinstance(value, str)}
    else:
        # No usable content type: sniff the body instead of rejecting a valid request.
        raw = (await request.body()).strip()
        if raw.startswith(b"{"):
            try:
                decoded = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise _invalid_body(f"the request body is not valid JSON: {exc}") from None
            if not isinstance(decoded, dict):
                raise _invalid_body(
                    "the JSON body must be an object with username and password"
                )
            payload = decoded
        elif raw:
            payload = dict(parse_qsl(raw.decode("utf-8", "replace")))

    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    if not username or not password:
        raise _invalid_body("both 'username' and 'password' are required")
    return LoginRequest(username=username, password=password)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Exchange credentials for a bearer token",
)
def login(
    request: Request,
    credentials: LoginRequest = Depends(login_credentials),
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Verify credentials and mint an HS256 access token."""
    client = request.client.host if request.client else "unknown"
    key = throttle.key(credentials.username, client)
    wait = throttle.retry_after(key)
    if wait:
        write_audit(
            db,
            action="auth.login_throttled",
            detail=f"login for '{credentials.username}' refused while locked out",
            ref=credentials.username,
            user=None,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"too many failed sign-in attempts; try again in {wait} seconds",
            headers={"Retry-After": str(wait)},
        )
    user = db.scalars(select(User).where(User.username == credentials.username)).first()
    if user is None or not verify_password(credentials.password, user.password_hash):
        throttle.record_failure(key)
        write_audit(
            db,
            action="auth.login_failed",
            detail=(
                f"rejected login for '{credentials.username}' "
                f"({'unknown user' if user is None else 'wrong password'})"
            ),
            ref=credentials.username,
            user=user,
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    throttle.record_success(key)
    token = create_access_token(str(user.id), user.role)
    write_audit(
        db,
        action="auth.login",
        detail=f"'{user.username}' signed in as {user.role}",
        ref=user.username,
        user=user,
        commit=True,
    )
    return TokenResponse(
        access_token=token["access_token"],
        token_type=token["token_type"],
        role=user.role,
        username=user.username,
        expires_at=token["expires_at"],
        expires_in=token["expires_in"],
    )
