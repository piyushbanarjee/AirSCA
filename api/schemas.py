"""Shared Pydantic v2 response models for the scan and finding routes.

The routers in :mod:`api.routers.scans` and :mod:`api.routers.findings` import these
models; request-side parsing stays next to the routes that use it.

Reachability fields (added on top of the original contract, which is unchanged):

* every :class:`FindingItem` carries ``is_reachable`` and ``reachability_reason``;
* :class:`PackageRow` and :class:`GraphNode` carry an aggregated ``is_reachable``
  (``null`` when the package or vulnerability has no findings);
* :class:`ScanStats` - the scan summary stored in ``scans.stats`` - carries
  ``total_vulnerabilities``, ``reachable_vulnerabilities``,
  ``noise_reduction_percentage`` and the package-level :class:`ReachabilitySummary`.

``GET /api/projects`` answers with :class:`ProjectListResponse`: the allowed project roots
(:class:`ProjectRoot`) and their immediate sub-folders (:class:`ProjectEntry`).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator

__all__ = [
    "EvidenceBlock",
    "PackageReachabilityDetail",
    "ReachabilitySummary",
    "ScanStats",
    "ScanSummary",
    "ScanListResponse",
    "PackageRow",
    "ScanDetailResponse",
    "FindingPackage",
    "FindingVulnerability",
    "FindingAdvisory",
    "FindingItem",
    "FindingListResponse",
    "GraphNode",
    "GraphLink",
    "GraphSummary",
    "GraphResponse",
    "ThreatVectorBlock",
    "EnrichmentEnvelope",
    "ProjectRoot",
    "ProjectEntry",
    "ProjectListResponse",
]


# --- scans -----------------------------------------------------------------------------


class EvidenceBlock(BaseModel):
    """The stored manifest a scan was produced from."""

    id: Optional[str] = None
    filename: str
    sha256: str
    size_bytes: int
    created_at: Optional[datetime] = None
    #: Only meaningful on ingestion: ``true`` when an identical manifest was already
    #: stored and the existing row was reused. ``null`` when a scan is read back.
    reused: Optional[bool] = None


class PackageReachabilityDetail(BaseModel):
    """Why one flagged distribution was judged reachable or not."""

    reachable: bool = True
    matched_import: Optional[str] = None
    reason: str = ""
    candidates: list[str] = Field(default_factory=list)


class ReachabilitySummary(BaseModel):
    """Package-level import-reachability outcome of a scan.

    ``analyzed`` is ``false`` when no ``project_path`` was supplied or the analysis could
    not complete; every finding is then treated as reachable.
    """

    analyzed: bool = False
    project_path: Optional[str] = None
    complete: bool = True
    packages: dict[str, bool] = Field(default_factory=dict)
    details: dict[str, PackageReachabilityDetail] = Field(default_factory=dict)
    total: int = 0
    reachable: int = 0
    unreachable: int = 0
    noise_reduction_percentage: float = 0.0
    files_scanned: int = 0
    files_failed_parse: int = 0
    #: Files above the AST size limit whose imports were recovered by streaming.
    files_regex_scanned: int = 0
    files_skipped: int = 0
    warnings: list[str] = Field(default_factory=list)
    #: Why the analysis is incomplete (unreadable file, size ceiling, walk limit).
    incomplete_reasons: list[str] = Field(default_factory=list)


class ScanStats(BaseModel):
    """Deterministic counters for one scan. Every field defaults, so a failed scan validates."""

    total: int = 0
    lines: int = 0
    pinned: int = 0
    unresolved: int = 0
    skipped: int = 0
    invalid: int = 0
    packages: int = 0
    vulnerable_packages: int = 0
    vulnerabilities: int = 0
    findings: int = 0
    severity: dict[str, int] = Field(default_factory=dict)
    #: Distinct deduplicated vulnerabilities in the scan.
    total_vulnerabilities: int = 0
    #: Vulnerabilities affecting at least one reachable package.
    reachable_vulnerabilities: int = 0
    #: ``(total - reachable) / total * 100`` over vulnerabilities, 2 decimals.
    noise_reduction_percentage: float = 0.0
    reachability: ReachabilitySummary = Field(default_factory=ReachabilitySummary)

    @model_validator(mode="before")
    @classmethod
    def _backfill_reachability(cls, data: Any) -> Any:
        """Scans stored before reachability existed read as "not analyzed", never as noise."""
        if isinstance(data, dict) and "total_vulnerabilities" not in data:
            filled = dict(data)
            vulnerabilities = filled.get("vulnerabilities", 0)
            filled["total_vulnerabilities"] = vulnerabilities
            filled["reachable_vulnerabilities"] = vulnerabilities
            filled["noise_reduction_percentage"] = 0.0
            return filled
        return data


class ScanSummary(BaseModel):
    """One row of ``GET /api/scans``."""

    id: str
    status: str
    created_at: datetime
    evidence: EvidenceBlock
    stats: ScanStats
    warnings: list[str] = Field(default_factory=list)


class ScanListResponse(BaseModel):
    """Paginated scan history, newest first."""

    total: int
    limit: int
    offset: int
    items: list[ScanSummary] = Field(default_factory=list)


class PackageRow(BaseModel):
    """One dependency of a scan with its assessment outcome."""

    entity_id: str
    key: str
    name: str
    norm_name: str
    version: Optional[str] = None
    status: str
    reason: str = ""
    specifier: str = ""
    markers: Optional[str] = None
    extras: list[str] = Field(default_factory=list)
    raw_line: str = ""
    line_no: int = 0
    finding_count: int = 0
    cvss_score: Optional[float] = None
    severity: str = "UNKNOWN"
    vulnerabilities: list[str] = Field(default_factory=list)
    #: ``true`` when any finding of this package is reachable; ``null`` without findings.
    is_reachable: Optional[bool] = None
    reachability_reason: Optional[str] = None


class ScanDetailResponse(BaseModel):
    """``GET /api/scans/{id}`` - metadata plus the per-package status breakdown."""

    id: str
    status: str
    created_at: datetime
    evidence: EvidenceBlock
    stats: ScanStats
    warnings: list[str] = Field(default_factory=list)
    breakdown: dict[str, int] = Field(default_factory=dict)
    packages: list[PackageRow] = Field(default_factory=list)


# --- findings --------------------------------------------------------------------------


class FindingPackage(BaseModel):
    """The package side of a finding."""

    entity_id: str
    key: str
    name: str
    norm_name: str
    version: Optional[str] = None
    status: Optional[str] = None


class FindingVulnerability(BaseModel):
    """The deduplicated vulnerability side of a finding."""

    entity_id: str
    key: str
    source_ids: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)


class FindingAdvisory(BaseModel):
    """The advisory record a finding was derived from."""

    id: str
    osv_id: str
    summary: str = ""
    details: str = ""
    aliases: list[str] = Field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    severity_label: str = "UNKNOWN"


class FindingItem(BaseModel):
    """One deterministic match, flattened for the findings table and the drawer."""

    id: str
    scan_id: str
    matched_version: str
    explanation: str = ""
    fixed_versions: list[str] = Field(default_factory=list)
    osv_id: str
    advisory_id: str
    severity: str = "UNKNOWN"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    package: FindingPackage
    vulnerability: FindingVulnerability
    advisory: FindingAdvisory
    is_reachable: bool = True
    reachability_reason: Optional[str] = None


class FindingListResponse(BaseModel):
    """Paginated, filterable findings for one scan."""

    total: int
    limit: int
    offset: int
    items: list[FindingItem] = Field(default_factory=list)


# --- graph -----------------------------------------------------------------------------


class GraphNode(BaseModel):
    """One node of the radial payload."""

    id: str
    type: str
    key: str
    label: str
    ring: int
    radius: float
    severity: Optional[str] = None
    cvss: Optional[float] = None
    version: Optional[str] = None
    status: Optional[str] = None
    direct_exposure_count: int = 0
    source_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    #: PACKAGE / VULNERABILITY nodes: ``true`` when any of their findings is reachable.
    is_reachable: Optional[bool] = None


class GraphLink(BaseModel):
    """One edge of the radial payload."""

    source: str
    target: str
    type: str


class GraphSummary(BaseModel):
    """Scan-level counters rendered alongside the graph."""

    packages: int = 0
    vulnerable_packages: int = 0
    vulnerabilities: int = 0
    findings: int = 0
    unresolved: int = 0
    severity: dict[str, int] = Field(default_factory=dict)


class GraphResponse(BaseModel):
    """``GET /api/scans/{id}/graph`` - the D3 payload."""

    scan_id: str
    summary: GraphSummary
    nodes: list[GraphNode] = Field(default_factory=list)
    links: list[GraphLink] = Field(default_factory=list)


# --- enrichment ------------------------------------------------------------------------


class ThreatVectorBlock(BaseModel):
    """The qualitative result block of an enrichment."""

    threat_vector: str = ""
    exploit_prerequisites: list[str] = Field(default_factory=list)
    mitigations: list[str] = Field(default_factory=list)
    attacker_capability: str = ""
    confidence: float = 0.0


class EnrichmentEnvelope(BaseModel):
    """The enrichment envelope: identical whether the model or the fallback produced it."""

    status: str
    source: str
    model: str
    latency_ms: int = 0
    cached: bool = False
    result: ThreatVectorBlock


# --- project folders -------------------------------------------------------------------


class ProjectRoot(BaseModel):
    """One entry of ``REACHABILITY_ALLOWED_ROOTS``, resolved."""

    path: str
    exists: bool


class ProjectEntry(BaseModel):
    """An immediate sub-folder of an allowed root that can be scanned."""

    name: str
    path: str
    root: str
    has_requirements: bool


class ProjectListResponse(BaseModel):
    """``GET /api/projects`` - folders available for reachability scans."""

    roots: list[ProjectRoot] = Field(default_factory=list)
    projects: list[ProjectEntry] = Field(default_factory=list)
    #: ``true`` when the listing hit its cap and more folders exist.
    truncated: bool = False


class PdfRenderRequest(BaseModel):
    """Self-contained report HTML sent to ``POST /api/scans/{id}/report.pdf``."""

    html: str = Field(min_length=1)
