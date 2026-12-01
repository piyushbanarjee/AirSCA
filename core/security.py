"""Authentication and authorization.

Passwords are hashed with bcrypt (the ``bcrypt`` package used directly, so there is no
passlib backend-detection surprise), sessions are stateless HS256 JWTs, and authorization is
a three-rung ladder: ``viewer`` < ``analyst`` < ``admin``.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import get_settings
from db.models import User
from db.session import get_db

__all__ = [
    "ROLE_RANK",
    "ROLES",
    "BCRYPT_MAX_BYTES",
    "hash_password",
    "verify_password",
    "create_access_token",
    "decode_token",
    "bearer_scheme",
    "get_current_user",
    "get_optional_user",
    "require_role",
    "role_rank",
]

#: Role ladder. A user satisfies a requirement when their rank is >= the required rank.
ROLE_RANK: dict[str, int] = {"viewer": 0, "analyst": 1, "admin": 2}

#: Valid role names, least privileged first.
ROLES: tuple[str, ...] = ("viewer", "analyst", "admin")

#: bcrypt only consumes the first 72 bytes of a password; longer input raises in bcrypt 5.x.
BCRYPT_MAX_BYTES = 72

bearer_scheme = HTTPBearer(auto_error=False)


def _password_bytes(password: str) -> bytes:
    """UTF-8 encode a password and truncate the *bytes* to bcrypt's 72-byte limit.

    Truncating bytes rather than characters keeps multi-byte passwords from being cut in the
    middle of a code point by bcrypt itself.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    return password.encode("utf-8")[:BCRYPT_MAX_BYTES]


def hash_password(password: str) -> str:
    """Return a bcrypt hash of *password* as an ASCII string."""
    return bcrypt.hashpw(_password_bytes(password), bcrypt.gensalt()).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    """Return ``True`` when *password* matches *password_hash*.

    A malformed or empty stored hash is treated as a failed verification, never an error.
    """
    if not password_hash:
        return False
    try:
        return bcrypt.checkpw(_password_bytes(password), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def role_rank(role: Optional[str]) -> int:
    """Rank of *role*; an unknown or missing role ranks below ``viewer``."""
    if not role:
        return -1
    return ROLE_RANK.get(str(role).strip().lower(), -1)


def create_access_token(
    sub: str, role: str, expires_minutes: Optional[int] = None
) -> dict[str, Any]:
    """Create a signed access token for *sub* carrying *role*.

    Returns ``{"access_token", "token_type", "expires_in", "expires_at"}``.
    """
    settings = get_settings()
    minutes = settings.JWT_EXPIRE_MINUTES if expires_minutes is None else expires_minutes
    issued_at = datetime.now(timezone.utc)
    expires_at = issued_at + timedelta(minutes=minutes)
    payload = {
        "sub": str(sub),
        "role": str(role),
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)
    if isinstance(token, bytes):  # PyJWT < 2 compatibility; harmless on 2.x
        token = token.decode("ascii")
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": minutes * 60,
        "expires_at": expires_at.isoformat(),
    }


def decode_token(token: str) -> dict[str, Any]:
    """Decode and validate a token, raising :class:`jwt.PyJWTError` when it is not usable."""
    settings = get_settings()
    return jwt.decode(
        token,
        settings.JWT_SECRET,
        algorithms=[settings.JWT_ALGORITHM],
        options={"require": ["exp", "sub"]},
    )


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the bearer token into a live :class:`~db.models.User` row."""
    if credentials is None or not credentials.credentials:
        raise _unauthorized("Missing bearer token")
    if (credentials.scheme or "").lower() != "bearer":
        raise _unauthorized("Unsupported authorization scheme")

    try:
        payload = decode_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise _unauthorized("Token has expired") from None
    except jwt.PyJWTError:
        raise _unauthorized("Invalid token") from None

    subject = payload.get("sub")
    if not subject:
        raise _unauthorized("Token is missing a subject")

    user: Optional[User] = None
    try:
        user_id = uuid.UUID(str(subject))
    except (ValueError, AttributeError, TypeError):
        user_id = None
    if user_id is not None:
        user = db.get(User, user_id)
    if user is None:
        user = db.scalars(select(User).where(User.username == str(subject))).first()
    if user is None:
        raise _unauthorized("User no longer exists")
    return user

def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Optional[User]:
    """Like :func:`get_current_user`, but a missing or bad token yields ``None``."""
    if credentials is None or not credentials.credentials:
        return None
    try:
        return get_current_user(credentials, db)
    except HTTPException:
        return None


def require_role(*roles: str) -> Callable[[User], User]:
    """Build a dependency that admits users ranked at or above the lowest listed role."""
    if not roles:
        raise ValueError("require_role() needs at least one role")
    required = min(role_rank(role) for role in roles)
    if required < 0:
        raise ValueError(f"unknown role in {roles!r}; valid roles are {ROLES}")
    minimum_name = next(name for name, rank in ROLE_RANK.items() if rank == required)

    def dependency(current_user: User = Depends(get_current_user)) -> User:
        if role_rank(current_user.role) < required:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Role '{current_user.role}' is not permitted; "
                    f"'{minimum_name}' or higher is required"
                ),
            )
        return current_user

    return dependency
