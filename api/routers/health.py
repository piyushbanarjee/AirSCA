"""Health route: ``GET /api/health``.

Public, never authenticated, and never allowed to fail: a dead Ollama or an empty catalog
degrades ``status`` to ``degraded`` but the endpoint still answers 200 with a full picture
of the deployment. The handler is ``async`` because it awaits the Ollama probe; every
database query is handed to the Starlette threadpool.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from api.routers import APP_NAME, APP_VERSION, MAX_PAGE_SIZE
from core.config import get_settings
from core.offline_guard import guard_status
from core.security import get_optional_user
from db.models import Advisory, AdvisoryPackage, CatalogImport, Setting, User
from db.session import check_database, get_db
from services.ollama import ping

__all__ = ["router", "HealthResponse"]

router = APIRouter(prefix="/api", tags=["health"])

DEFAULT_STALENESS_LIMIT_DAYS = 30


class DatabaseHealth(BaseModel):
    """PostgreSQL reachability."""

    ok: bool
    version: Optional[str] = None
    error: Optional[str] = None
    url: Optional[str] = None


class OfflineGuardHealth(BaseModel):
    """State of the loopback-only socket guard."""

    installed: bool
    offline_mode: bool
    allowed: list[str] = Field(default_factory=list)
    covers: list[str] = Field(default_factory=list)


class CatalogHealth(BaseModel):
    """Size and freshness of the local advisory catalog."""

    advisories: int = 0
    advisory_packages: int = 0
    ecosystems: list[str] = Field(default_factory=list)
    last_import: Optional[dict[str, Any]] = None
    newest_advisory_at: Optional[str] = None
    age_days: Optional[float] = None
    stale: bool = True
    staleness_limit_days: int = DEFAULT_STALENESS_LIMIT_DAYS
    error: Optional[str] = None


class OllamaHealth(BaseModel):
    """Local LLM reachability. Enrichment degrades to the deterministic fallback."""

    reachable: bool = False
    model: str = ""
    model_present: bool = False
    models: list[str] = Field(default_factory=list)
    error: Optional[str] = None


class LimitsHealth(BaseModel):
    """Server-side limits the front end needs before it posts anything."""

    max_upload_bytes: int
    max_page_size: int


class HealthResponse(BaseModel):
    """The whole deployment, at a glance."""

    status: str
    app: str = APP_NAME
    version: str = APP_VERSION
    time: str
    #: ``public`` for anonymous callers, ``full`` when a valid bearer token was sent.
    detail_level: str = "public"
    database: Optional[DatabaseHealth] = None
    offline_guard: OfflineGuardHealth
    catalog: Optional[CatalogHealth] = None
    ollama: Optional[OllamaHealth] = None
    limits: LimitsHealth


def _staleness_limit_days(db: Session) -> int:
    """Read ``settings.staleness_limit_days``, falling back to 30 days."""
    try:
        setting = db.get(Setting, "staleness_limit_days")
    except SQLAlchemyError:
        return DEFAULT_STALENESS_LIMIT_DAYS
    if setting is None:
        return DEFAULT_STALENESS_LIMIT_DAYS
    value = setting.value
    if isinstance(value, dict):
        value = value.get("days", value.get("value"))
    try:
        days = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return DEFAULT_STALENESS_LIMIT_DAYS
    return days if days > 0 else DEFAULT_STALENESS_LIMIT_DAYS


def catalog_snapshot(db: Session) -> dict[str, Any]:
    """Counts, ecosystems and freshness of the catalog.

    ``advisories`` carries no timestamp of its own, so catalog freshness is measured from
    the most recent ``catalog_imports`` row - the moment advisory data last entered the
    air-gapped deployment.
    """
    limit_days = DEFAULT_STALENESS_LIMIT_DAYS
    try:
        advisories = int(db.scalar(select(func.count()).select_from(Advisory)) or 0)
        advisory_packages = int(
            db.scalar(select(func.count()).select_from(AdvisoryPackage)) or 0
        )
        ecosystems = sorted(
            {
                str(value)
                for value in db.scalars(select(AdvisoryPackage.ecosystem).distinct()).all()
                if value
            }
        )
        last = db.scalars(
            select(CatalogImport).order_by(CatalogImport.created_at.desc()).limit(1)
        ).first()
        limit_days = _staleness_limit_days(db)
    except SQLAlchemyError as exc:
        return {
            "advisories": 0,
            "advisory_packages": 0,
            "ecosystems": [],
            "last_import": None,
            "newest_advisory_at": None,
            "age_days": None,
            "stale": True,
            "staleness_limit_days": limit_days,
            "error": f"{type(exc).__name__}: {exc}",
        }

    last_import: Optional[dict[str, Any]] = None
    newest_at: Optional[str] = None
    age_days: Optional[float] = None
    if last is not None:
        created_at = last.created_at
        if created_at is not None and created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        last_import = {
            "id": str(last.id),
            "source": last.source,
            "sha256": last.sha256,
            "status": last.status,
            "records_imported": last.records_imported,
            "records_skipped": last.records_skipped,
            "records_failed": last.records_failed,
            "created_at": created_at.isoformat() if created_at else None,
        }
        if created_at is not None:
            newest_at = created_at.isoformat()
            age_days = round(
                (datetime.now(timezone.utc) - created_at).total_seconds() / 86400.0, 2
            )

    stale = advisories == 0 or age_days is None or age_days > limit_days
    return {
        "advisories": advisories,
        "advisory_packages": advisory_packages,
        "ecosystems": ecosystems,
        "last_import": last_import,
        "newest_advisory_at": newest_at,
        "age_days": age_days,
        "stale": stale,
        "staleness_limit_days": limit_days,
        "error": None,
    }


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Database, offline guard, catalog and Ollama status",
)
async def health(
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_optional_user),
) -> HealthResponse:
    """Report the deployment without ever failing on a degraded dependency.

    Anonymous callers get liveness, version, guard state and limits only; the DSN, server
    banner, catalog size and installed model list need a valid bearer token.
    """
    settings = get_settings()

    database = await run_in_threadpool(check_database)
    catalog = await run_in_threadpool(catalog_snapshot, db)

    try:
        probe = await ping()
    except Exception as exc:  # noqa: BLE001 - a dead Ollama can never fail this response
        probe = {
            "reachable": False,
            "models": [],
            "model_present": False,
            "error": f"{type(exc).__name__}: {exc}",
        }

    ollama = OllamaHealth(
        reachable=bool(probe.get("reachable")),
        model=settings.OLLAMA_MODEL,
        model_present=bool(probe.get("model_present")),
        models=[str(name) for name in probe.get("models") or []],
        error=probe.get("error"),
    )

    if not database.get("ok"):
        status_label = "error"
    elif not ollama.reachable or not ollama.model_present or catalog["stale"]:
        status_label = "degraded"
    else:
        status_label = "ok"

    full = user is not None
    return HealthResponse(
        status=status_label,
        time=datetime.now(timezone.utc).isoformat(),
        detail_level="full" if full else "public",
        database=(
            DatabaseHealth(
                ok=bool(database.get("ok")),
                version=database.get("version"),
                error=database.get("error"),
                url=database.get("url"),
            )
            if full
            else None
        ),
        offline_guard=OfflineGuardHealth(**guard_status()),
        catalog=CatalogHealth(**catalog) if full else None,
        ollama=ollama if full else None,
        limits=LimitsHealth(
            max_upload_bytes=settings.MAX_UPLOAD_BYTES,
            max_page_size=MAX_PAGE_SIZE,
        ),
    )
