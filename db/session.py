"""Database engine, session factory and the FastAPI session dependency.

AirSCA uses a synchronous SQLAlchemy engine throughout: route handlers are plain ``def``
functions, so Starlette runs them in its threadpool and the event loop is never blocked by
database I/O.
"""

from __future__ import annotations

from typing import Any, Iterator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from core.config import get_settings

__all__ = ["engine", "SessionLocal", "get_db", "session_scope", "check_database"]

_settings = get_settings()

#: Process-wide engine. ``pool_pre_ping`` makes a recycled connection survive a server restart.
engine: Engine = create_engine(
    _settings.DATABASE_URL,
    pool_pre_ping=True,
    future=True,
    pool_size=5,
    max_overflow=10,
)

SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, class_=Session)


def get_db() -> Iterator[Session]:
    """FastAPI dependency yielding a session that is always closed."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class session_scope:
    """Context manager for scripts and background work.

    Commits on a clean exit, rolls back on an exception, always closes.
    """

    def __init__(self) -> None:
        self.session: Session | None = None

    def __enter__(self) -> Session:
        self.session = SessionLocal()
        return self.session

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        assert self.session is not None
        try:
            if exc_type is None:
                self.session.commit()
            else:
                self.session.rollback()
        finally:
            self.session.close()
        return False


def check_database() -> dict[str, Any]:
    """Probe connectivity for ``GET /api/health`` and ``scripts/init_db.py``.

    Returns ``{"ok": bool, "version": str | None, "error": str | None, "url": str}`` where
    ``url`` has the password masked.
    """
    try:
        with engine.connect() as connection:
            version = connection.execute(text("SELECT version()")).scalar_one()
        return {
            "ok": True,
            "version": str(version),
            "error": None,
            "url": _settings.database_url_safe(),
        }
    except SQLAlchemyError as exc:
        return {
            "ok": False,
            "version": None,
            "error": f"{type(exc).__name__}: {exc}",
            "url": _settings.database_url_safe(),
        }
    except OSError as exc:
        return {
            "ok": False,
            "version": None,
            "error": f"{type(exc).__name__}: {exc}",
            "url": _settings.database_url_safe(),
        }
