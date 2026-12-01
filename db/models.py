"""SQLAlchemy 2.0 ORM models for AirSCA.

Twelve tables, all in the ``public`` schema of the PostgreSQL database:

``evidences``, ``scans``, ``entities``, ``links``, ``advisories``, ``advisory_packages``,
``findings``, ``enrichments``, ``catalog_imports``, ``users``, ``audit_log``, ``settings``.

The entity/link pair is the graph store: a scan produces one ``PROJECT`` entity, one
``PACKAGE`` entity per dependency and one ``VULNERABILITY`` entity per deduplicated
vulnerability, joined by ``CONTAINS`` and ``AFFECTED_BY`` links.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

__all__ = [
    "Base",
    "Evidence",
    "Scan",
    "Entity",
    "Link",
    "Advisory",
    "AdvisoryPackage",
    "Finding",
    "Enrichment",
    "CatalogImport",
    "User",
    "AuditLog",
    "Setting",
    "severity_from_score",
    "SEVERITY_BANDS",
    "SEVERITY_ORDER",
    "ENTITY_TYPES",
    "LINK_TYPES",
    "PACKAGE_STATUSES",
]

# --- shared vocabulary -----------------------------------------------------------------

ENTITY_TYPES: tuple[str, ...] = ("PROJECT", "PACKAGE", "VULNERABILITY")
LINK_TYPES: tuple[str, ...] = ("CONTAINS", "AFFECTED_BY")
PACKAGE_STATUSES: tuple[str, ...] = ("PINNED", "UNRESOLVED", "SKIPPED", "INVALID")

#: CVSS base-score thresholds, highest band first. The single definition in the codebase.
SEVERITY_BANDS: tuple[tuple[float, str], ...] = (
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
)

#: Severity labels ordered most severe first; used for deterministic sorting and counters.
SEVERITY_ORDER: tuple[str, ...] = (
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "NONE",
    "UNKNOWN",
)


def severity_from_score(score: Optional[float]) -> str:
    """Map a CVSS base score onto an AirSCA severity label.

    ``>= 9.0`` CRITICAL, ``>= 7.0`` HIGH, ``>= 4.0`` MEDIUM, ``> 0`` LOW, ``== 0`` NONE,
    ``None`` (or an unusable value) UNKNOWN.
    """
    if score is None:
        return "UNKNOWN"
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if value != value:  # NaN
        return "UNKNOWN"
    for threshold, label in SEVERITY_BANDS:
        if value >= threshold:
            return label
    if value > 0:
        return "LOW"
    if value == 0:
        return "NONE"
    return "UNKNOWN"


def _utcnow() -> datetime:
    """Timezone-aware current time, used as the Python-side default for timestamps."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for every AirSCA table."""


# --- evidence and scans ----------------------------------------------------------------


class Evidence(Base):
    """An ingested manifest, stored verbatim and addressed by its SHA-256."""

    __tablename__ = "evidences"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="evidence", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (Index("ix_evidences_sha256", "sha256"),)

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<Evidence {self.filename} {self.sha256[:12]}>"


class Scan(Base):
    """One analysis run over one piece of evidence."""

    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    evidence_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("evidences.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    stats: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    warnings: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)

    evidence: Mapped["Evidence"] = relationship(back_populates="scans")
    entities: Mapped[list["Entity"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    links: Mapped[list["Link"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        Index("ix_scans_created_at", "created_at"),
        Index("ix_scans_evidence_id", "evidence_id"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<Scan {self.id} {self.status}>"


# --- graph store -----------------------------------------------------------------------


class Entity(Base):
    """A graph node scoped to a single scan: PROJECT, PACKAGE or VULNERABILITY."""

    __tablename__ = "entities"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    key: Mapped[str] = mapped_column(String(512), nullable=False)
    name: Mapped[str] = mapped_column(String(512), nullable=False)
    version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    attrs: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    scan: Mapped["Scan"] = relationship(back_populates="entities")

    __table_args__ = (
        Index("ix_entities_scan_id", "scan_id"),
        Index("ix_entities_key", "key"),
        Index("ix_entities_type", "type"),
        Index("ix_entities_scan_id_type", "scan_id", "type"),
        UniqueConstraint("scan_id", "type", "key", name="uq_entities_scan_type_key"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<Entity {self.type} {self.key}>"


class Link(Base):
    """A directed edge between two entities of the same scan."""

    __tablename__ = "links"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    source_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    attrs: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    scan: Mapped["Scan"] = relationship(back_populates="links")
    source: Mapped["Entity"] = relationship(foreign_keys=[source_id])
    target: Mapped["Entity"] = relationship(foreign_keys=[target_id])

    __table_args__ = (
        Index("ix_links_scan_id", "scan_id"),
        Index("ix_links_source_id", "source_id"),
        Index("ix_links_target_id", "target_id"),
        Index("ix_links_scan_id_type", "scan_id", "type"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<Link {self.type} {self.source_id}->{self.target_id}>"


# --- vulnerability catalog -------------------------------------------------------------


class Advisory(Base):
    """One advisory record as imported from an offline OSV/NVD archive."""

    __tablename__ = "advisories"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    osv_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    aliases: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    severity_label: Mapped[str] = mapped_column(String(16), nullable=False, default="UNKNOWN")
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    packages: Mapped[list["AdvisoryPackage"]] = relationship(
        back_populates="advisory", cascade="all, delete-orphan", passive_deletes=True
    )
    enrichments: Mapped[list["Enrichment"]] = relationship(
        back_populates="advisory", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        Index("ix_advisories_osv_id", "osv_id"),
        Index("ix_advisories_severity_label", "severity_label"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<Advisory {self.osv_id} {self.severity_label}>"


class AdvisoryPackage(Base):
    """The affected-package block of an advisory, one row per package/ecosystem pair."""

    __tablename__ = "advisory_packages"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    advisory_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False
    )
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False, default="PyPI")
    norm_name: Mapped[str] = mapped_column(String(512), nullable=False)
    ranges: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    versions: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)

    advisory: Mapped["Advisory"] = relationship(back_populates="packages")

    __table_args__ = (
        Index("ix_advisory_packages_norm_name", "norm_name"),
        Index("ix_advisory_packages_norm_name_ecosystem", "norm_name", "ecosystem"),
        Index("ix_advisory_packages_advisory_id", "advisory_id"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<AdvisoryPackage {self.ecosystem}:{self.norm_name}>"


# --- scan results ----------------------------------------------------------------------


class Finding(Base):
    """A deterministic match between a pinned package of a scan and an advisory.

    ``is_reachable`` is the import-reachability verdict for the package (``True`` unless the
    project's source was analysed and never imports it; unreachable findings are kept, only
    deprioritised). ``reachability_reason`` explains the verdict, e.g.
    ``imported as yaml in app/config.py``.
    """

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    package_entity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    vulnerability_entity_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False
    )
    advisory_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False
    )
    matched_version: Mapped[str] = mapped_column(String(128), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fixed_versions: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    is_reachable: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    reachability_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    scan: Mapped["Scan"] = relationship(back_populates="findings")
    package_entity: Mapped["Entity"] = relationship(foreign_keys=[package_entity_id])
    vulnerability_entity: Mapped["Entity"] = relationship(
        foreign_keys=[vulnerability_entity_id]
    )
    advisory: Mapped["Advisory"] = relationship()

    __table_args__ = (
        Index("ix_findings_scan_id", "scan_id"),
        Index("ix_findings_advisory_id", "advisory_id"),
        Index("ix_findings_package_entity_id", "package_entity_id"),
        Index("ix_findings_vulnerability_entity_id", "vulnerability_entity_id"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<Finding {self.matched_version} advisory={self.advisory_id}>"


class Enrichment(Base):
    """A cached qualitative enrichment produced by the local LLM for one advisory."""

    __tablename__ = "enrichments"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    advisory_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False
    )
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="unavailable")
    result: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    advisory: Mapped["Advisory"] = relationship(back_populates="enrichments")

    __table_args__ = (
        Index("ix_enrichments_advisory_id", "advisory_id"),
        Index("ix_enrichments_advisory_id_model", "advisory_id", "model"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<Enrichment {self.advisory_id} {self.model} {self.status}>"


class CatalogImport(Base):
    """Audit record of one offline catalog archive import."""

    __tablename__ = "catalog_imports"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    source: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ok")
    records_imported: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    __table_args__ = (
        Index("ix_catalog_imports_created_at", "created_at"),
        Index("ix_catalog_imports_sha256", "sha256"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<CatalogImport {self.source} {self.status}>"


# --- identity and auditing -------------------------------------------------------------


class User(Base):
    """An operator account. Roles form the ladder viewer < analyst < admin."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    username: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="viewer")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    __table_args__ = (Index("ix_users_username", "username"),)

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<User {self.username} {self.role}>"


class AuditLog(Base):
    """Append-only trail of state-changing and security-relevant actions."""

    __tablename__ = "audit_log"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ref: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    user: Mapped[Optional["User"]] = relationship()

    __table_args__ = (
        Index("ix_audit_log_created_at", "created_at"),
        Index("ix_audit_log_user_id", "user_id"),
        Index("ix_audit_log_action", "action"),
    )

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<AuditLog {self.action} {self.ref}>"


class Setting(Base):
    """Key/value system settings, seeded by ``scripts/init_db.py``."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB, nullable=False, default=dict)

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"<Setting {self.key}>"
