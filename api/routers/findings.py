"""Finding route: ``POST /api/findings/{id}/enrich``.

The only route that talks to the local LLM. It is ``async`` because it awaits Ollama, and
every database touch is handed to the Starlette threadpool. Enrichment is qualitative
context only - it never influences matching, scoring or any deterministic result - and a
dead Ollama degrades to the labelled deterministic fallback instead of failing.
"""

from __future__ import annotations

import uuid
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from api.routers import as_uuid, write_audit
from api.schemas import EnrichmentEnvelope, ThreatVectorBlock  # noqa: F401 - re-exported
from core.config import get_settings
from core.security import require_role
from db.models import Advisory, Enrichment, Finding, User
from db.session import get_db
from services.ollama import extract_threat_vector

__all__ = ["router", "EnrichmentEnvelope"]

router = APIRouter(prefix="/api/findings", tags=["findings"])


def _result_block(result: Any) -> dict[str, Any]:
    """Normalise a stored or freshly produced result block to the five contract keys."""
    data = result if isinstance(result, dict) else {}

    def strings(key: str) -> list[str]:
        value = data.get(key)
        if not isinstance(value, (list, tuple)):
            return []
        return [str(item) for item in value if item is not None]

    try:
        confidence = float(data.get("confidence") or 0.0)
    except (TypeError, ValueError):
        confidence = 0.0

    return {
        "threat_vector": str(data.get("threat_vector") or ""),
        "exploit_prerequisites": strings("exploit_prerequisites"),
        "mitigations": strings("mitigations"),
        "attacker_capability": str(data.get("attacker_capability") or ""),
        "confidence": max(0.0, min(1.0, confidence)),
    }


def _load_context(db: Session, finding_id: str, model: str) -> dict[str, Any]:
    """Load the advisory behind a finding plus any reusable enrichment row."""
    identifier = as_uuid(finding_id)
    finding = db.get(Finding, identifier) if identifier is not None else None
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"finding '{finding_id}' was not found",
        )
    advisory = db.get(Advisory, finding.advisory_id)
    if advisory is None:  # pragma: no cover - FK guarantees the row exists
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"the advisory of finding '{finding_id}' is missing",
        )

    cached = db.scalars(
        select(Enrichment)
        .where(
            Enrichment.advisory_id == advisory.id,
            Enrichment.model == model,
            Enrichment.status == "ok",
        )
        .order_by(Enrichment.created_at.desc(), Enrichment.id.desc())
        .limit(1)
    ).first()

    return {
        "scan_id": str(finding.scan_id),
        "advisory_id": advisory.id,
        "osv_id": advisory.osv_id,
        "summary": advisory.summary or "",
        "details": advisory.details or "",
        "cvss_vector": advisory.cvss_vector,
        "cached": None
        if cached is None
        else {
            "status": "ok",
            "source": "cache",
            "model": cached.model,
            "latency_ms": int(cached.latency_ms or 0),
            "cached": True,
            "result": _result_block(cached.result),
        },
    }


def _persist(
    db: Session,
    advisory_id: uuid.UUID,
    osv_id: str,
    envelope: dict[str, Any],
    finding_id: str,
    user: Optional[User],
    from_cache: bool,
) -> None:
    """Store a fresh enrichment (ok or unavailable) and audit the request."""
    if not from_cache:
        db.add(
            Enrichment(
                advisory_id=advisory_id,
                model=str(envelope.get("model") or ""),
                status=str(envelope.get("status") or "unavailable"),
                result=_result_block(envelope.get("result")),
                latency_ms=int(envelope.get("latency_ms") or 0),
            )
        )
    write_audit(
        db,
        action="finding.enrich",
        detail=(
            f"enriched {osv_id} with model '{envelope.get('model')}' - "
            f"status={envelope.get('status')} source={envelope.get('source')} "
            f"latency={envelope.get('latency_ms')}ms"
        ),
        ref=str(finding_id),
        user=user,
    )
    db.commit()


@router.post(
    "/{finding_id}/enrich",
    response_model=EnrichmentEnvelope,
    summary="Qualitative threat-vector context for one finding",
)
async def enrich_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("analyst")),
) -> EnrichmentEnvelope:
    """Reuse a successful enrichment when one exists, otherwise ask the local model."""
    model = get_settings().OLLAMA_MODEL
    context = await run_in_threadpool(_load_context, db, finding_id, model)

    cached = context["cached"]
    if cached is not None:
        await run_in_threadpool(
            _persist,
            db,
            context["advisory_id"],
            context["osv_id"],
            cached,
            finding_id,
            current_user,
            True,
        )
        return EnrichmentEnvelope(**cached)

    envelope = await extract_threat_vector(
        context["summary"],
        context["details"],
        context["cvss_vector"],
        context["osv_id"],
    )
    payload = {
        "status": str(envelope.get("status") or "unavailable"),
        "source": str(envelope.get("source") or "fallback"),
        "model": str(envelope.get("model") or model),
        "latency_ms": int(envelope.get("latency_ms") or 0),
        "cached": bool(envelope.get("cached")),
        "result": _result_block(envelope.get("result")),
    }
    await run_in_threadpool(
        _persist,
        db,
        context["advisory_id"],
        context["osv_id"],
        payload,
        finding_id,
        current_user,
        False,
    )
    return EnrichmentEnvelope(**payload)
