"""Audit route: ``GET /api/audit``.

Admin only. The audit trail is append-only; nothing in the API mutates or deletes a row.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from api.routers import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, clamp_limit
from core.security import require_role
from db.models import AuditLog, User
from db.session import get_db

__all__ = ["router", "AuditEntry", "AuditListResponse"]

router = APIRouter(prefix="/api/audit", tags=["audit"])


class AuditEntry(BaseModel):
    """One audit row with the acting user's name joined in."""

    id: str
    user_id: Optional[str] = None
    username: Optional[str] = None
    action: str
    detail: str = ""
    ref: Optional[str] = None
    created_at: datetime


class AuditListResponse(BaseModel):
    """Paginated audit trail, newest first."""

    total: int
    limit: int
    offset: int
    items: list[AuditEntry] = Field(default_factory=list)


@router.get("", response_model=AuditListResponse, summary="Audit trail, newest first")
def list_audit(
    limit: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(0, ge=0),
    action: Optional[str] = Query(None, description="exact action, or a comma list"),
    q: Optional[str] = Query(None, description="free text over action, detail and ref"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
) -> AuditListResponse:
    """Every recorded action, with the username of the operator who performed it."""
    page = clamp_limit(limit)

    conditions: list[Any] = []
    if action:
        actions = [item.strip() for item in str(action).split(",") if item.strip()]
        if actions:
            conditions.append(AuditLog.action.in_(actions))
    if q:
        needle = f"%{str(q).strip()}%"
        conditions.append(
            or_(
                AuditLog.action.ilike(needle),
                AuditLog.detail.ilike(needle),
                AuditLog.ref.ilike(needle),
            )
        )

    total = int(
        db.scalar(select(func.count(AuditLog.id)).where(*conditions)) or 0
    )
    rows = db.execute(
        select(AuditLog, User.username)
        .join(User, User.id == AuditLog.user_id, isouter=True)
        .where(*conditions)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(page)
        .offset(offset)
    ).all()

    items = [
        AuditEntry(
            id=str(entry.id),
            user_id=str(entry.user_id) if entry.user_id else None,
            username=username,
            action=entry.action,
            detail=entry.detail or "",
            ref=entry.ref,
            created_at=entry.created_at,
        )
        for entry, username in rows
    ]
    return AuditListResponse(total=total, limit=page, offset=offset, items=items)
