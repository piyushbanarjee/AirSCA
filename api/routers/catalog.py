"""Catalog routes: offline archive import and catalog status.

``POST /api/catalog/import`` is admin-only, path-confined to ``DATASETS_DIR`` and run in
the Starlette threadpool so a multi-minute import never blocks the event loop.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from api.routers import write_audit
from api.routers.health import catalog_snapshot
from core.security import require_role
from db.models import SEVERITY_ORDER, Advisory, User
from db.session import check_database, get_db
from services.importer import (
    ArchiveNotFound,
    UnsafeArchivePath,
    import_archive,
    list_archives,
    resolve_archive_path,
)

__all__ = ["router", "CatalogImportRequest", "CatalogImportResponse", "CatalogStatusResponse"]

router = APIRouter(prefix="/api/catalog", tags=["catalog"])


class CatalogImportRequest(BaseModel):
    """The archive to import, named relative to ``DATASETS_DIR``."""

    filename: str = Field(min_length=1, max_length=512)


class CatalogImportResponse(BaseModel):
    """The ``catalog_imports`` row written by one import."""

    id: Optional[str] = None
    source: str
    sha256: str
    status: str
    records_imported: int = 0
    records_skipped: int = 0
    records_failed: int = 0
    warnings: list[str] = Field(default_factory=list)
    created_at: Optional[str] = None


class CatalogStatusResponse(BaseModel):
    """Size, composition and freshness of the local advisory catalog."""

    advisories: int = 0
    advisory_packages: int = 0
    ecosystems: list[str] = Field(default_factory=list)
    severity: dict[str, int] = Field(default_factory=dict)
    last_import: Optional[dict[str, Any]] = None
    newest_advisory_at: Optional[str] = None
    age_days: Optional[float] = None
    stale: bool = True
    staleness_limit_days: int = 30
    database_version: Optional[str] = None
    archives: list[dict[str, Any]] = Field(default_factory=list)
    checked_at: str


@router.post(
    "/import",
    response_model=CatalogImportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Import an offline OSV/NVD ZIP archive from the datasets directory",
)
async def import_catalog(
    payload: CatalogImportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
) -> CatalogImportResponse:
    """Import one archive. The path is confined to ``DATASETS_DIR`` before anything opens it."""
    filename = payload.filename.strip()
    try:
        await run_in_threadpool(resolve_archive_path, filename)
    except UnsafeArchivePath as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from None
    except ArchiveNotFound as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from None

    try:
        result = await run_in_threadpool(import_archive, db, filename)
    except (UnsafeArchivePath, ArchiveNotFound) as exc:  # pragma: no cover - re-checked
        code = (
            status.HTTP_400_BAD_REQUEST
            if isinstance(exc, UnsafeArchivePath)
            else status.HTTP_404_NOT_FOUND
        )
        raise HTTPException(status_code=code, detail=str(exc)) from None
    except Exception as exc:  # noqa: BLE001 - report the failure, do not leak a traceback
        await run_in_threadpool(db.rollback)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"the import failed: {type(exc).__name__}: {exc}",
        ) from exc

    def record_audit() -> None:
        write_audit(
            db,
            action="catalog.import",
            detail=(
                f"imported '{result.source}' (sha256={result.sha256[:12]}): "
                f"{result.records_imported} imported, {result.records_skipped} skipped, "
                f"{result.records_failed} failed - status {result.status}"
            ),
            ref=str(result.id) if result.id else result.source,
            user=current_user,
            commit=True,
        )

    await run_in_threadpool(record_audit)
    return CatalogImportResponse(**result.to_dict())


@router.get(
    "/status",
    response_model=CatalogStatusResponse,
    summary="Catalog size, composition, freshness and available archives",
)
def catalog_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("viewer")),
) -> CatalogStatusResponse:
    """What the air-gapped catalog currently contains and how old it is."""
    snapshot = catalog_snapshot(db)

    severity = {label: 0 for label in SEVERITY_ORDER}
    rows = db.execute(
        select(Advisory.severity_label, func.count(Advisory.id)).group_by(
            Advisory.severity_label
        )
    ).all()
    for label, count in rows:
        key = str(label or "UNKNOWN").upper()
        if key not in severity:
            key = "UNKNOWN"
        severity[key] += int(count or 0)

    database = check_database()
    return CatalogStatusResponse(
        advisories=snapshot["advisories"],
        advisory_packages=snapshot["advisory_packages"],
        ecosystems=snapshot["ecosystems"],
        severity=severity,
        last_import=snapshot["last_import"],
        newest_advisory_at=snapshot["newest_advisory_at"],
        age_days=snapshot["age_days"],
        stale=snapshot["stale"],
        staleness_limit_days=snapshot["staleness_limit_days"],
        database_version=database.get("version"),
        archives=list_archives(),
        checked_at=datetime.now(timezone.utc).isoformat(),
    )
