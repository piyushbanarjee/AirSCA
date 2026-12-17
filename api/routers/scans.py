"""Scan routes: ingestion, listing, detail, findings and the blast-radius graph.

``POST /api/scans`` is the whole deterministic pipeline - parse, match, dedupe, persist -
and the only mutating route here. Every handler is a plain ``def`` so Starlette runs it in
its threadpool with a synchronous session; the single ``async`` piece is the body reader,
which has to await the upload.

Import reachability: ``POST /api/scans`` also accepts an optional ``project_path`` (a
directory on this machine; AirSCA is a loopback-only single-machine tool). When it is
given without a manifest, ``<project_path>/requirements.txt`` is scanned. The project's
``.py`` files are parsed by :mod:`services.reachability` and every finding records
``is_reachable`` / ``reachability_reason``. Unreachable findings are labelled and
deprioritised, never removed. Without a ``project_path`` - or when the analysis fails or is
incomplete - every finding stays reachable, so risk is never hidden.

``project_path`` must resolve inside one of ``REACHABILITY_ALLOWED_ROOTS``
(:mod:`services.project_roots`). A NUL byte or more than 1024 characters is a 400. A
network/device path, or any path that resolves outside every root (including through a
junction or symlink), is a 403 with one generic message, decided before any existence
check and recorded in the audit log as ``scan.rejected``. Inside a root, a missing path or
a non-directory is a 400.

Ordering: the request's read-only auth transaction is committed first, then the project is
walked (threadpool thread, no transaction open, no scan row yet), and only then are the
evidence and scan rows written, the catalog matched and the walk result evaluated.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, aliased
from starlette.concurrency import run_in_threadpool

from api.routers import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    as_uuid,
    clamp_limit,
    write_audit,
)
from api.schemas import (
    EvidenceBlock,
    FindingAdvisory,
    FindingItem,
    FindingListResponse,
    FindingPackage,
    FindingVulnerability,
    GraphResponse,
    PackageRow,
    PdfRenderRequest,
    ScanDetailResponse,
    ScanListResponse,
    ScanStats,
    ScanSummary,
)
from core.config import get_settings
from core.security import require_role
from db.models import (
    SEVERITY_ORDER,
    Advisory,
    Entity,
    Evidence,
    Finding,
    Link,
    Scan,
    User,
    severity_from_score,
)
from db.session import get_db
from services.dedupe import group_advisories
from services.graph_builder import ScanNotFound, build_graph
from services.pdf_report import PdfRendererUnavailableError, render_html_to_pdf
from services.matcher import match_packages
from services.parser import (
    STATUS_PINNED,
    STATUS_UNRESOLVED,
    canonical_name,
    parse_requirements,
)
from services.project_roots import (
    MAX_PROJECT_PATH_CHARS,
    OUTSIDE_ROOTS_DETAIL,
    containing_root,
    is_network_or_device_path,
    resolve_allowed_roots,
    resolve_candidate,
)
from services.reachability import (
    ImportScanResult,
    ReachabilityResult,
    evaluate_reachability,
    extract_imports,
)

__all__ = ["router"]

logger = logging.getLogger("airsca")

router = APIRouter(prefix="/api/scans", tags=["scans"])

_JSON_TYPES = ("application/json", "text/json")
_MULTIPART = "multipart/form-data"
_URLENCODED = "application/x-www-form-urlencoded"

DEFAULT_MANIFEST_FILENAME = "requirements.txt"
PERSISTED_STATUSES = (STATUS_PINNED, STATUS_UNRESOLVED)

NOT_ANALYZED_REASON = "reachability not analyzed: no project_path was supplied"
FAILSAFE_REASON = "reachability analysis incomplete; treated as reachable"
MAX_REACHABILITY_WARNINGS = 50


# --- request models --------------------------------------------------------------------


@dataclass
class ManifestUpload:
    """A manifest that has been read, size-checked and hashed."""

    filename: str
    content: str
    sha256: str
    size_bytes: int


class ManifestRequest(BaseModel):
    """JSON body accepted by ``POST /api/scans``."""

    content: str
    filename: str = DEFAULT_MANIFEST_FILENAME


# --- body reader -----------------------------------------------------------------------


def _too_large(size: int, maximum: int) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
        detail=(
            f"the manifest is {size} bytes which exceeds the {maximum} byte "
            "MAX_UPLOAD_BYTES limit"
        ),
    )


def _invalid_body(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=detail)


def _safe_filename(value: Any) -> str:
    """Reduce a submitted filename to a bare, bounded name."""
    text = str(value or "").strip().replace("\\", "/")
    text = text.rsplit("/", 1)[-1].strip()
    if not text or text in (".", ".."):
        return DEFAULT_MANIFEST_FILENAME
    return text[:512]


def _decode(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    return text.lstrip("\ufeff")


@dataclass
class ScanInput:
    """What ``POST /api/scans`` was asked to scan: a manifest, a project directory, or both."""

    manifest: Optional[ManifestUpload]
    project_path: Optional[str]


def _manifest_from_bytes(data: bytes, filename: str) -> ManifestUpload:
    """Size-check, decode and hash a manifest (413 too large, 422 empty)."""
    maximum = get_settings().MAX_UPLOAD_BYTES
    if len(data) > maximum:
        raise _too_large(len(data), maximum)
    text = _decode(data)
    if not text.strip():
        raise _invalid_body("the manifest is empty")

    return ManifestUpload(
        filename=filename,
        content=text,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
    )


def _project_path_field(value: Any) -> Optional[str]:
    """Validate the optional ``project_path`` field; a blank value counts as absent."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise _invalid_body("'project_path' must be a string naming a local directory")
    stripped = value.strip()
    return stripped or None


async def scan_input(request: Request) -> ScanInput:
    """Read the manifest and/or ``project_path`` from multipart, JSON or a form body.

    The manifest comes from multipart field ``file`` or from ``content`` (JSON / form);
    ``project_path`` is accepted by all three. The only ``async`` step of the ingestion
    path: the handler itself stays synchronous.
    """
    settings = get_settings()
    maximum = settings.MAX_UPLOAD_BYTES

    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > maximum:
        raise _too_large(int(declared), maximum)

    content_type = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    filename = DEFAULT_MANIFEST_FILENAME
    data: Optional[bytes] = None
    project_path: Optional[str]

    if content_type == _MULTIPART:
        async with request.form() as form:
            project_path = _project_path_field(form.get("project_path"))
            upload = form.get("file")
            if isinstance(upload, str):
                data = upload.encode("utf-8")
                filename = _safe_filename(form.get("filename"))
            elif upload is not None:
                data = await upload.read()
                filename = _safe_filename(upload.filename or form.get("filename"))
    elif content_type in _JSON_TYPES:
        raw = await request.body()
        if len(raw) > maximum:
            raise _too_large(len(raw), maximum)
        try:
            decoded = json.loads(raw or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise _invalid_body(f"the request body is not valid JSON: {exc}") from None
        if not isinstance(decoded, dict):
            raise _invalid_body(
                "the JSON body must be an object carrying the manifest text in 'content' "
                "and/or a 'project_path'"
            )
        project_path = _project_path_field(decoded.get("project_path"))
        if "content" in decoded:
            body = ManifestRequest(
                content=str(decoded.get("content") or ""),
                filename=_safe_filename(decoded.get("filename")),
            )
            data = body.content.encode("utf-8")
            filename = body.filename
    elif content_type == _URLENCODED:
        raw = await request.body()
        if len(raw) > maximum:
            raise _too_large(len(raw), maximum)
        fields = dict(parse_qsl(raw.decode("utf-8", "replace")))
        project_path = _project_path_field(fields.get("project_path"))
        if "content" in fields:
            data = str(fields["content"]).encode("utf-8")
            filename = _safe_filename(fields.get("filename"))
    else:
        raise _invalid_body(
            "send multipart/form-data with a 'file' field or JSON with a 'content' field"
        )

    if data is None and project_path is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "send a manifest ('file' or 'content') or a 'project_path' whose "
                "directory contains requirements.txt"
            ),
        )

    manifest = _manifest_from_bytes(data, filename) if data is not None else None
    return ScanInput(manifest=manifest, project_path=project_path)


def _bad_project(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


def _reject_outside(raw: str, db: Session, user: User) -> HTTPException:
    """Audit an out-of-root ``project_path`` and build the generic 403 (no path details)."""
    write_audit(
        db,
        action="scan.rejected",
        detail=f"project_path rejected (outside the allowed project roots): {raw[:500]!r}",
        user=user,
        commit=True,
    )
    return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=OUTSIDE_ROOTS_DETAIL)


def _resolve_project_dir(raw: str, db: Session, user: User) -> Path:
    """Resolve ``project_path`` to an existing directory under an allowed root.

    Order matters: malformed input is a 400; a network/device path is refused from the
    string alone (no filesystem access, so no SMB round-trip); the containment test runs
    on the resolved path before any existence check, so every out-of-root path gets the
    same 403 whether it exists or not. Only inside a root do the 400s for a missing path or
    a non-directory apply.
    """
    if "\x00" in raw:
        raise _bad_project("project_path contains a NUL byte")
    if len(raw) > MAX_PROJECT_PATH_CHARS:
        raise _bad_project(f"project_path is longer than {MAX_PROJECT_PATH_CHARS} characters")
    if is_network_or_device_path(raw):
        raise _reject_outside(raw, db, user)
    try:
        resolved = resolve_candidate(raw)
    except (OSError, RuntimeError, ValueError):
        raise _bad_project("project_path is not a valid path") from None
    roots = [
        root
        for root in resolve_allowed_roots(get_settings().REACHABILITY_ALLOWED_ROOTS)
        if root.path is not None
    ]
    if containing_root(resolved, roots) is None:
        raise _reject_outside(raw, db, user)
    try:
        exists = resolved.exists()
        is_dir = resolved.is_dir()
    except (OSError, ValueError) as exc:
        raise _bad_project(f"project_path '{raw}' cannot be resolved: {exc}") from None
    if not exists:
        raise _bad_project(f"project_path '{raw}' does not exist")
    if not is_dir:
        raise _bad_project(f"project_path '{raw}' is not a directory")
    return resolved


def _project_manifest(project_dir: Path) -> ManifestUpload:
    """Read ``<project_dir>/requirements.txt`` with the same limits as an upload."""
    manifest = project_dir / DEFAULT_MANIFEST_FILENAME
    if not manifest.is_file():
        raise _bad_project(
            f"project_path '{project_dir}' has no {DEFAULT_MANIFEST_FILENAME}; "
            "upload a manifest instead"
        )
    maximum = get_settings().MAX_UPLOAD_BYTES
    try:
        size = manifest.stat().st_size
        if size > maximum:
            raise _too_large(size, maximum)
        data = manifest.read_bytes()
    except OSError as exc:
        raise _bad_project(f"'{manifest}' could not be read: {exc}") from None
    return _manifest_from_bytes(data, DEFAULT_MANIFEST_FILENAME)


# --- helpers ---------------------------------------------------------------------------


def _severity_rank(label: Optional[str]) -> int:
    if label in SEVERITY_ORDER:
        return SEVERITY_ORDER.index(label)
    return len(SEVERITY_ORDER)


def _evidence_block(evidence: Evidence, reused: Optional[bool] = None) -> EvidenceBlock:
    return EvidenceBlock(
        id=str(evidence.id),
        filename=evidence.filename,
        sha256=evidence.sha256,
        size_bytes=evidence.size_bytes,
        created_at=evidence.created_at,
        reused=reused,
    )


def _warnings(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [str(item) for item in value if item is not None]


def _stats(value: Any) -> ScanStats:
    return ScanStats(**value) if isinstance(value, dict) else ScanStats()


def _load_scan(db: Session, scan_id: str) -> Scan:
    identifier = as_uuid(scan_id)
    scan = db.get(Scan, identifier) if identifier is not None else None
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"scan '{scan_id}' was not found"
        )
    return scan


def _empty_severity() -> dict[str, int]:
    return {label: 0 for label in SEVERITY_ORDER}


def _not_analyzed_summary(
    flagged: list[str], project_path: Optional[str], complete: bool
) -> dict[str, Any]:
    """Reachability block for a scan whose findings are all treated as reachable."""
    return {
        "analyzed": False,
        "project_path": project_path,
        "complete": complete,
        "packages": {name: True for name in flagged},
        "details": {},
        "total": len(flagged),
        "reachable": len(flagged),
        "unreachable": 0,
        "noise_reduction_percentage": 0.0,
        "files_scanned": 0,
        "files_failed_parse": 0,
        "files_regex_scanned": 0,
        "files_skipped": 0,
        "warnings": [],
        "incomplete_reasons": [],
    }


def _capped_warnings(items: list[str]) -> list[str]:
    if len(items) <= MAX_REACHABILITY_WARNINGS:
        return list(items)
    omitted = len(items) - MAX_REACHABILITY_WARNINGS
    return items[:MAX_REACHABILITY_WARNINGS] + [
        f"... {omitted} more reachability warning(s) omitted"
    ]


def _extract_project_imports(
    project_dir: Path,
) -> tuple[Optional[ImportScanResult], Optional[Exception]]:
    """Walk *project_dir* with the configured limits. Never raises.

    Runs in the request's threadpool thread with no database transaction open.
    """
    settings = get_settings()
    try:
        scan_result = extract_imports(
            project_dir,
            max_files=settings.REACHABILITY_MAX_FILES,
            max_dirs=settings.REACHABILITY_MAX_DIRS,
            max_walk_seconds=settings.REACHABILITY_MAX_WALK_SECONDS,
            max_file_bytes=settings.REACHABILITY_MAX_FILE_BYTES,
            max_fallback_file_bytes=settings.REACHABILITY_MAX_FALLBACK_FILE_BYTES,
        )
    except Exception as exc:  # noqa: BLE001 - reachability must never fail a scan
        logger.warning("import extraction of %s failed: %r", project_dir, exc)
        return None, exc
    return scan_result, None


def _failed_reachability(
    exc: Exception, project_path: Optional[str], flagged: list[str]
) -> tuple[dict[str, bool], dict[str, str], dict[str, Any], list[str]]:
    message = (
        f"reachability analysis failed ({type(exc).__name__}: {exc}); "
        "every finding is treated as reachable"
    )
    summary = _not_analyzed_summary(flagged, project_path, complete=False)
    summary["warnings"] = [message]
    return (
        {name: True for name in flagged},
        {name: FAILSAFE_REASON for name in flagged},
        summary,
        [message],
    )


def _assess_reachability(
    scan_result: Optional[ImportScanResult],
    scan_error: Optional[Exception],
    project_path: Optional[str],
    flagged: list[str],
) -> tuple[dict[str, bool], dict[str, str], dict[str, Any], list[str]]:
    """Import reachability for the flagged (canonical) package names. Never raises.

    *scan_result* / *scan_error* come from :func:`_extract_project_imports`, which ran
    before matching. Returns ``(reachable_by_name, reason_by_name, summary, warnings)``.
    Without a project path, or when the analysis failed or is incomplete, every package
    is reachable.
    """
    if project_path is None:
        return (
            {name: True for name in flagged},
            {name: NOT_ANALYZED_REASON for name in flagged},
            _not_analyzed_summary(flagged, None, complete=True),
            [],
        )
    if scan_error is not None or scan_result is None:
        error = scan_error or RuntimeError("the project was not walked")
        return _failed_reachability(error, project_path, flagged)

    try:
        result: ReachabilityResult = evaluate_reachability(flagged, scan_result)
    except Exception as exc:  # noqa: BLE001 - reachability must never fail a scan
        logger.warning("reachability evaluation of %s failed: %r", project_path, exc)
        return _failed_reachability(exc, project_path, flagged)

    warnings = _capped_warnings(result.warnings)
    if not result.complete:
        summary = _not_analyzed_summary(flagged, project_path, complete=False)
        summary.update(
            files_scanned=result.files_scanned,
            files_failed_parse=result.files_failed_parse,
            files_regex_scanned=result.files_regex_scanned,
            files_skipped=result.files_skipped,
            incomplete_reasons=_capped_warnings(result.incomplete_reasons),
        )
        warnings.append(
            "the reachability analysis is incomplete; every finding is treated as reachable"
        )
        summary["warnings"] = warnings
        return (
            {name: True for name in flagged},
            {name: FAILSAFE_REASON for name in flagged},
            summary,
            warnings,
        )

    summary = {**result.to_dict(), "analyzed": True, "project_path": project_path}
    summary["warnings"] = warnings
    return (
        dict(result.packages),
        {name: detail.reason for name, detail in result.details.items()},
        summary,
        warnings,
    )


def _run_pipeline(
    db: Session,
    scan: Scan,
    evidence: Evidence,
    filename: str,
    *,
    scan_result: Optional[ImportScanResult] = None,
    scan_error: Optional[Exception] = None,
    project_path: Optional[str] = None,
) -> tuple[dict[str, Any], list[str]]:
    """Parse, match, dedupe, assess reachability and persist the graph of one scan.

    The project walk already happened (see :func:`create_scan`); only its result is
    evaluated here, after matching.
    """
    parsed = parse_requirements(evidence.content, filename)
    matches, match_warnings = match_packages(
        db, parsed.packages, get_settings().MATCH_ECOSYSTEMS or None
    )

    flattened = [match for name in sorted(matches) for match in matches[name]]
    groups = group_advisories(flattened)

    # ``matches`` is keyed by canonical name: these are the vulnerable distributions.
    flagged = sorted(name for name, items in matches.items() if items)
    reachable_by_name, reason_by_name, reachability, reachability_warnings = (
        _assess_reachability(scan_result, scan_error, project_path, flagged)
    )

    project = Entity(
        scan_id=scan.id,
        type="PROJECT",
        key=filename,
        name=filename,
        version=None,
        attrs={
            "filename": filename,
            "sha256": evidence.sha256,
            "size_bytes": evidence.size_bytes,
            "source_ids": [],
        },
    )
    db.add(project)

    package_entities: dict[str, Entity] = {}
    by_norm_name: dict[str, list[Entity]] = {}
    for package in parsed.packages:
        if package.status not in PERSISTED_STATUSES or not package.norm_name:
            continue
        key = f"pkg:{package.norm_name}@{package.version or 'unresolved'}"
        if key in package_entities:
            continue
        entity = Entity(
            scan_id=scan.id,
            type="PACKAGE",
            key=key,
            name=package.name or package.norm_name,
            version=package.version,
            attrs=package.to_dict(),
        )
        db.add(entity)
        package_entities[key] = entity
        by_norm_name.setdefault(package.norm_name, []).append(entity)

    vulnerability_entities: dict[str, Entity] = {}
    entity_by_advisory: dict[uuid.UUID, Entity] = {}
    for group in groups:
        entity = Entity(
            scan_id=scan.id,
            type="VULNERABILITY",
            key=group.canonical_key,
            name=group.canonical_key,
            version=None,
            attrs=group.to_dict(),
        )
        db.add(entity)
        vulnerability_entities[group.canonical_key] = entity
        for advisory_id in group.advisory_ids:
            entity_by_advisory[advisory_id] = entity

    db.flush()  # assign primary keys before the links and findings reference them

    for entity in package_entities.values():
        db.add(
            Link(
                scan_id=scan.id,
                source_id=project.id,
                target_id=entity.id,
                type="CONTAINS",
                attrs={"status": entity.attrs.get("status")},
            )
        )

    severity_counts = _empty_severity()
    for group in groups:
        label = group.severity_label if group.severity_label in severity_counts else "UNKNOWN"
        severity_counts[label] += 1

    seen_links: set[tuple[uuid.UUID, uuid.UUID]] = set()
    vulnerable_packages: set[uuid.UUID] = set()
    vuln_reachability: dict[uuid.UUID, list[bool]] = {}
    findings_count = 0

    for norm_name in sorted(matches):
        candidates = by_norm_name.get(norm_name, [])
        for package_entity in candidates:
            if not package_entity.version:
                continue
            for match in matches[norm_name]:
                if match.matched_version != package_entity.version:
                    continue
                vulnerability = entity_by_advisory.get(match.advisory_id)
                if vulnerability is None:
                    continue
                edge = (package_entity.id, vulnerability.id)
                if edge not in seen_links:
                    seen_links.add(edge)
                    db.add(
                        Link(
                            scan_id=scan.id,
                            source_id=package_entity.id,
                            target_id=vulnerability.id,
                            type="AFFECTED_BY",
                            attrs={
                                "severity_label": match.severity_label,
                                "cvss_score": match.cvss_score,
                            },
                        )
                    )
                is_reachable = reachable_by_name.get(norm_name, True)
                db.add(
                    Finding(
                        scan_id=scan.id,
                        package_entity_id=package_entity.id,
                        vulnerability_entity_id=vulnerability.id,
                        advisory_id=match.advisory_id,
                        matched_version=match.matched_version,
                        explanation=match.explanation,
                        fixed_versions=list(match.fixed_versions),
                        is_reachable=is_reachable,
                        reachability_reason=reason_by_name.get(norm_name),
                    )
                )
                findings_count += 1
                vulnerable_packages.add(package_entity.id)
                vuln_reachability.setdefault(vulnerability.id, []).append(is_reachable)

    db.flush()

    # Vulnerability-level metric: a vulnerability is noise only when every one of its
    # findings is unreachable. Without a completed analysis nothing is noise.
    total_vulnerabilities = len(vulnerability_entities)
    unreachable_vulnerabilities = sum(
        1 for flags in vuln_reachability.values() if flags and not any(flags)
    )
    reachable_vulnerabilities = (
        total_vulnerabilities - unreachable_vulnerabilities
        if reachability["analyzed"]
        else total_vulnerabilities
    )
    noise_reduction = (
        round(
            (total_vulnerabilities - reachable_vulnerabilities)
            / total_vulnerabilities
            * 100,
            2,
        )
        if total_vulnerabilities
        else 0.0
    )

    counts = parsed.counts
    pinned = int(counts.get("pinned", 0))
    unresolved = int(counts.get("unresolved", 0))
    stats = {
        "total": pinned + unresolved,
        "lines": int(counts.get("total", 0)),
        "pinned": pinned,
        "unresolved": unresolved,
        "skipped": int(counts.get("skipped", 0)),
        "invalid": int(counts.get("invalid", 0)),
        "packages": len(package_entities),
        "vulnerable_packages": len(vulnerable_packages),
        "vulnerabilities": len(vulnerability_entities),
        "findings": findings_count,
        "severity": severity_counts,
        "total_vulnerabilities": total_vulnerabilities,
        "reachable_vulnerabilities": reachable_vulnerabilities,
        "noise_reduction_percentage": noise_reduction,
        "reachability": reachability,
    }
    warnings = (
        _warnings(parsed.warnings)
        + _warnings(match_warnings)
        + [f"reachability: {item}" for item in reachability_warnings]
    )
    return stats, warnings


# --- routes ----------------------------------------------------------------------------


@router.post(
    "",
    response_model=ScanSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a manifest and run the deterministic scan pipeline",
)
def create_scan(
    scan_request: ScanInput = Depends(scan_input),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("analyst")),
) -> ScanSummary:
    """Ingest a manifest, match it against the local catalog and persist the graph.

    With ``project_path`` the project's own ``requirements.txt`` is used when no manifest
    is sent, and the project's ``.py`` files decide which findings are reachable.
    """
    raw_project_path = scan_request.project_path
    project_dir = (
        _resolve_project_dir(raw_project_path, db, current_user) if raw_project_path else None
    )
    if scan_request.manifest is not None:
        upload = scan_request.manifest
    elif project_dir is not None:
        upload = _project_manifest(project_dir)
    else:  # pragma: no cover - scan_input already rejects this with 400
        raise _bad_project("send a manifest or a project_path")
    project_note = f"project_path='{raw_project_path}'" if raw_project_path else "project_path=none"

    # Authentication only SELECTed, so nothing is pending. Commit ends that read
    # transaction and returns the connection to the pool, so no transaction is open (and no
    # connection sits "idle in transaction") during the filesystem walk below. Commit, not
    # rollback: with expire_on_commit=False current_user stays loaded for the audit row.
    db.commit()
    scan_result, scan_error = (
        _extract_project_imports(project_dir) if project_dir is not None else (None, None)
    )

    evidence = db.scalars(select(Evidence).where(Evidence.sha256 == upload.sha256)).first()
    reused = evidence is not None
    if evidence is None:
        evidence = Evidence(
            filename=upload.filename,
            sha256=upload.sha256,
            content=upload.content,
            size_bytes=upload.size_bytes,
        )
        db.add(evidence)
        db.flush()

    scan = Scan(evidence_id=evidence.id, status="running", stats={}, warnings=[])
    db.add(scan)
    # Commit the shell of the scan first: if the pipeline fails, the rollback must not take
    # the row with it, because the failure has to be recorded against this scan id.
    db.commit()

    try:
        stats, warnings = _run_pipeline(
            db,
            scan,
            evidence,
            upload.filename,
            scan_result=scan_result,
            scan_error=scan_error,
            project_path=raw_project_path,
        )
        scan.status = "completed"
        scan.stats = stats
        scan.warnings = warnings
        reach = stats["reachability"]
        write_audit(
            db,
            action="scan.create",
            detail=(
                f"scanned '{upload.filename}' ({upload.size_bytes} bytes, "
                f"sha256={upload.sha256[:12]}): {stats['pinned']} pinned, "
                f"{stats['unresolved']} unresolved, {stats['findings']} finding(s), "
                f"{stats['vulnerabilities']} vulnerability group(s); {project_note}; "
                f"reachability analyzed={reach['analyzed']} "
                f"{reach['reachable']}/{reach['total']} package(s) reachable, "
                f"{stats['reachable_vulnerabilities']}/{stats['total_vulnerabilities']} "
                f"vulnerabilities reachable, "
                f"noise_reduction={stats['noise_reduction_percentage']}%"
            ),
            ref=str(scan.id),
            user=current_user,
        )
        db.commit()
    except Exception as exc:  # noqa: BLE001 - the failure is recorded, then re-raised
        db.rollback()
        message = f"{type(exc).__name__}: {exc}"
        scan.status = "failed"
        scan.stats = {}
        scan.warnings = [message]
        write_audit(
            db,
            action="scan.failed",
            detail=f"scan of '{upload.filename}' ({project_note}) failed - {message}",
            ref=str(scan.id),
            user=current_user,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"the scan pipeline failed: {message}",
        ) from exc

    return ScanSummary(
        id=str(scan.id),
        status=scan.status,
        created_at=scan.created_at,
        evidence=_evidence_block(evidence, reused=reused),
        stats=_stats(scan.stats),
        warnings=_warnings(scan.warnings),
    )


@router.get("", response_model=ScanListResponse, summary="Scan history, newest first")
def list_scans(
    limit: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("viewer")),
) -> ScanListResponse:
    """Every past scan with its stats - the application inventory of the front end."""
    page = clamp_limit(limit)
    total = int(db.scalar(select(func.count()).select_from(Scan)) or 0)
    rows = db.execute(
        select(Scan, Evidence)
        .join(Evidence, Evidence.id == Scan.evidence_id)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(page)
        .offset(offset)
    ).all()

    items = [
        ScanSummary(
            id=str(scan.id),
            status=scan.status,
            created_at=scan.created_at,
            evidence=_evidence_block(evidence),
            stats=_stats(scan.stats),
            warnings=_warnings(scan.warnings),
        )
        for scan, evidence in rows
    ]
    return ScanListResponse(total=total, limit=page, offset=offset, items=items)


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Scan metadata plus the per-package status breakdown",
)
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("viewer")),
) -> ScanDetailResponse:
    """One scan, with every declared dependency and what the matcher concluded about it."""
    scan = _load_scan(db, scan_id)
    evidence = db.get(Evidence, scan.evidence_id)
    if evidence is None:  # pragma: no cover - FK guarantees the row exists
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"the evidence of scan '{scan_id}' is missing",
        )

    packages = list(
        db.scalars(
            select(Entity).where(Entity.scan_id == scan.id, Entity.type == "PACKAGE")
        ).all()
    )

    exposure: dict[uuid.UUID, dict[str, Any]] = {}
    rows = db.execute(
        select(Finding, Advisory, Entity.key)
        .join(Advisory, Advisory.id == Finding.advisory_id)
        .join(Entity, Entity.id == Finding.vulnerability_entity_id)
        .where(Finding.scan_id == scan.id)
    ).all()
    for finding, advisory, vulnerability_key in rows:
        bucket = exposure.setdefault(
            finding.package_entity_id,
            {
                "count": 0,
                "cvss": None,
                "severity": "NONE",
                "keys": set(),
                "reachable": [],
                "reason": None,
            },
        )
        bucket["count"] += 1
        bucket["reachable"].append(bool(finding.is_reachable))
        if bucket["reason"] is None and finding.reachability_reason:
            bucket["reason"] = finding.reachability_reason
        bucket["keys"].add(str(vulnerability_key))
        score = advisory.cvss_score
        if score is not None and (bucket["cvss"] is None or score > bucket["cvss"]):
            bucket["cvss"] = score
        if _severity_rank(advisory.severity_label) < _severity_rank(bucket["severity"]):
            bucket["severity"] = advisory.severity_label

    breakdown: dict[str, int] = {}
    rows_out: list[PackageRow] = []
    for entity in packages:
        attrs = entity.attrs if isinstance(entity.attrs, dict) else {}
        package_status = str(attrs.get("status") or "UNRESOLVED")
        breakdown[package_status] = breakdown.get(package_status, 0) + 1
        bucket = exposure.get(entity.id)
        if bucket:
            severity = str(bucket["severity"])
            score = bucket["cvss"]
            keys = sorted(bucket["keys"])
            count = int(bucket["count"])
            package_reachable: Optional[bool] = any(bucket["reachable"])
            package_reason: Optional[str] = bucket["reason"]
        else:
            severity = "UNKNOWN" if package_status == STATUS_UNRESOLVED else "NONE"
            score = None
            keys = []
            count = 0
            package_reachable = None
            package_reason = None
        rows_out.append(
            PackageRow(
                entity_id=str(entity.id),
                key=entity.key,
                name=entity.name,
                norm_name=str(attrs.get("norm_name") or canonical_name(entity.name)),
                version=entity.version,
                status=package_status,
                reason=str(attrs.get("reason") or ""),
                specifier=str(attrs.get("specifier") or ""),
                markers=attrs.get("markers"),
                extras=[str(item) for item in attrs.get("extras") or []],
                raw_line=str(attrs.get("raw_line") or ""),
                line_no=int(attrs.get("line_no") or 0),
                finding_count=count,
                cvss_score=score,
                severity=severity,
                vulnerabilities=keys,
                is_reachable=package_reachable,
                reachability_reason=package_reason,
            )
        )

    rows_out.sort(
        key=lambda row: (
            _severity_rank(row.severity),
            -(row.cvss_score if row.cvss_score is not None else -1.0),
            row.norm_name,
            row.version or "",
        )
    )

    stats = _stats(scan.stats)
    breakdown.setdefault(STATUS_PINNED, 0)
    breakdown.setdefault(STATUS_UNRESOLVED, 0)
    breakdown["SKIPPED"] = stats.skipped
    breakdown["INVALID"] = stats.invalid

    return ScanDetailResponse(
        id=str(scan.id),
        status=scan.status,
        created_at=scan.created_at,
        evidence=_evidence_block(evidence),
        stats=stats,
        warnings=_warnings(scan.warnings),
        breakdown=breakdown,
        packages=rows_out,
    )


@router.get(
    "/{scan_id}/findings",
    response_model=FindingListResponse,
    summary="Filterable, paginated findings of one scan",
)
def list_findings(
    scan_id: str,
    limit: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = Query(None, description="severity label, or a comma list"),
    package: Optional[str] = Query(None, description="package name substring"),
    q: Optional[str] = Query(None, description="free text over id, summary and package"),
    min_cvss: Optional[float] = Query(None, ge=0.0, le=10.0),
    reachable: Optional[bool] = Query(
        None, description="filter by import reachability; omitted = no filter"
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("viewer")),
) -> FindingListResponse:
    """Every advisory that demonstrably affects a pinned dependency of this scan."""
    scan = _load_scan(db, scan_id)
    page = clamp_limit(limit)

    package_entity = aliased(Entity)
    vulnerability_entity = aliased(Entity)

    conditions: list[Any] = [Finding.scan_id == scan.id]
    if severity:
        labels = [
            item.strip().upper() for item in str(severity).split(",") if item.strip()
        ]
        if labels:
            conditions.append(Advisory.severity_label.in_(labels))
    if package:
        needle = f"%{str(package).strip()}%"
        conditions.append(
            or_(package_entity.name.ilike(needle), package_entity.key.ilike(needle))
        )
    if q:
        needle = f"%{str(q).strip()}%"
        conditions.append(
            or_(
                Advisory.osv_id.ilike(needle),
                Advisory.summary.ilike(needle),
                Advisory.details.ilike(needle),
                package_entity.name.ilike(needle),
                vulnerability_entity.key.ilike(needle),
            )
        )
    if min_cvss is not None:
        conditions.append(Advisory.cvss_score >= float(min_cvss))
    if reachable is not None:
        conditions.append(Finding.is_reachable.is_(reachable))

    def joined(statement: Any) -> Any:
        return (
            statement.join(Advisory, Advisory.id == Finding.advisory_id)
            .join(package_entity, package_entity.id == Finding.package_entity_id)
            .join(
                vulnerability_entity,
                vulnerability_entity.id == Finding.vulnerability_entity_id,
            )
            .where(*conditions)
        )

    total = int(
        db.scalar(joined(select(func.count(Finding.id)).select_from(Finding))) or 0
    )
    rows = db.execute(
        joined(select(Finding, Advisory, package_entity, vulnerability_entity))
        .order_by(
            Advisory.cvss_score.desc().nullslast(),
            Advisory.osv_id.asc(),
            package_entity.name.asc(),
            Finding.id.asc(),
        )
        .limit(page)
        .offset(offset)
    ).all()

    items: list[FindingItem] = []
    for finding, advisory, package_row, vulnerability_row in rows:
        package_attrs = package_row.attrs if isinstance(package_row.attrs, dict) else {}
        vulnerability_attrs = (
            vulnerability_row.attrs if isinstance(vulnerability_row.attrs, dict) else {}
        )
        severity_label = advisory.severity_label or severity_from_score(advisory.cvss_score)
        items.append(
            FindingItem(
                id=str(finding.id),
                scan_id=str(finding.scan_id),
                matched_version=finding.matched_version,
                explanation=finding.explanation,
                fixed_versions=[str(item) for item in finding.fixed_versions or []],
                osv_id=advisory.osv_id,
                advisory_id=str(advisory.id),
                severity=severity_label,
                cvss_score=advisory.cvss_score,
                cvss_vector=advisory.cvss_vector,
                package=FindingPackage(
                    entity_id=str(package_row.id),
                    key=package_row.key,
                    name=package_row.name,
                    norm_name=str(
                        package_attrs.get("norm_name") or canonical_name(package_row.name)
                    ),
                    version=package_row.version,
                    status=package_attrs.get("status"),
                ),
                vulnerability=FindingVulnerability(
                    entity_id=str(vulnerability_row.id),
                    key=vulnerability_row.key,
                    source_ids=[
                        str(item) for item in vulnerability_attrs.get("source_ids") or []
                    ],
                    aliases=[str(item) for item in vulnerability_attrs.get("aliases") or []],
                ),
                advisory=FindingAdvisory(
                    id=str(advisory.id),
                    osv_id=advisory.osv_id,
                    summary=advisory.summary or "",
                    details=advisory.details or "",
                    aliases=[str(item) for item in advisory.aliases or []],
                    cvss_score=advisory.cvss_score,
                    cvss_vector=advisory.cvss_vector,
                    severity_label=severity_label,
                ),
                is_reachable=bool(finding.is_reachable),
                reachability_reason=finding.reachability_reason,
            )
        )

    return FindingListResponse(total=total, limit=page, offset=offset, items=items)


@router.get(
    "/{scan_id}/graph",
    response_model=GraphResponse,
    summary="Scan-scoped radial blast-radius payload for D3",
)
def get_scan_graph(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("viewer")),
) -> GraphResponse:
    """Rings 0/1/2 - project, packages, deduplicated vulnerabilities."""
    try:
        payload = build_graph(db, scan_id)
    except ScanNotFound as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
        ) from None
    return GraphResponse(**payload)


@router.post(
    "/{scan_id}/report.pdf",
    summary="Render a self-contained printable report HTML document to PDF offline",
    responses={200: {"content": {"application/pdf": {}}}},
)
async def export_scan_pdf(
    scan_id: str,
    body: PdfRenderRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("viewer")),
) -> Response:
    """Verify the scan exists and convert the report HTML to PDF offline."""
    scan = await run_in_threadpool(_load_scan, db, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"scan '{scan_id}' was not found",
        )
    try:
        pdf_bytes = await run_in_threadpool(render_html_to_pdf, body.html)
    except PdfRendererUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=str(exc),
        ) from None
    short_id = str(scan.id)[:8]
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="airsca-report-{short_id}.pdf"',
            "Cache-Control": "no-store",
        },
    )
