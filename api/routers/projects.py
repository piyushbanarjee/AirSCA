"""Project folders available for import-reachability scans.

``GET /api/projects`` lists the configured ``REACHABILITY_ALLOWED_ROOTS`` and their
immediate sub-folders, so the Scan page can offer them. It is read-only, needs the
``analyst`` role (the role that can start a scan) and never descends below the first level.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from api.schemas import ProjectEntry, ProjectListResponse, ProjectRoot
from core.config import get_settings
from core.security import require_role
from db.models import User
from db.session import get_db
from services.project_roots import list_projects, resolve_allowed_roots

__all__ = ["router"]

router = APIRouter(prefix="/api/projects", tags=["projects"])


@router.get(
    "",
    response_model=ProjectListResponse,
    summary="Project folders available for reachability scans",
)
def list_project_folders(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("analyst")),
) -> ProjectListResponse:
    """Allowed roots plus their immediate sub-folders (hidden and vendored names excluded)."""
    # Authentication only SELECTed; end that read transaction before touching the disk.
    db.commit()
    roots = resolve_allowed_roots(get_settings().REACHABILITY_ALLOWED_ROOTS)
    projects, truncated = list_projects(roots)
    return ProjectListResponse(
        roots=[
            ProjectRoot(path=str(root.path) if root.path else root.configured, exists=root.exists)
            for root in roots
        ],
        projects=[ProjectEntry(**item) for item in projects],
        truncated=truncated,
    )
