"""Blast-radius graph assembly.

Turns the scan-scoped ``entities`` / ``links`` / ``findings`` rows into the radial payload
the D3 v7 front end renders:

* ring 0 - the PROJECT node,
* ring 1 - one PACKAGE node per declared dependency,
* ring 2 - one VULNERABILITY node per deduplicated vulnerability.

Three queries, no N+1. The output is fully deterministic - nodes are ordered by
``(ring, label)`` and links by ``(source label, target label, type)`` - so two consecutive
calls serialise byte-identically.

PACKAGE and VULNERABILITY nodes carry ``is_reachable``: ``true`` when any of their findings
is import-reachable, ``false`` when all are unreachable, ``null`` without findings (and on
the PROJECT node).
"""

from __future__ import annotations

import uuid
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from db.models import (
    SEVERITY_ORDER,
    Entity,
    Finding,
    Link,
    Scan,
    severity_from_score,
)

__all__ = ["ScanNotFound", "build_graph", "PROJECT_RADIUS", "RING_BY_TYPE"]


class ScanNotFound(LookupError):
    """Raised when the requested scan does not exist (the API maps this to 404)."""


#: Ring assignment per entity type.
RING_BY_TYPE: dict[str, int] = {"PROJECT": 0, "PACKAGE": 1, "VULNERABILITY": 2}

PROJECT_RADIUS = 40.0
PACKAGE_BASE_RADIUS = 20.0
PACKAGE_RADIUS_STEP = 3.0
PACKAGE_EXPOSURE_CAP = 5
VULNERABILITY_MIN_RADIUS = 12.0
VULNERABILITY_RADIUS_FACTOR = 3.0


def _as_uuid(value: Any) -> Optional[uuid.UUID]:
    if isinstance(value, uuid.UUID):
        return value
    if value is None:
        return None
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def _attrs(entity: Entity) -> dict[str, Any]:
    return entity.attrs if isinstance(entity.attrs, dict) else {}


def _float_attr(attrs: dict[str, Any], *names: str) -> Optional[float]:
    for name in names:
        if name not in attrs:
            continue
        value = attrs[name]
        if value is None:
            continue
        try:
            number = float(value)
        except (TypeError, ValueError):
            continue
        if number != number:
            continue
        return number
    return None


def _str_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [str(item) for item in value if item is not None]


def _label(entity: Entity) -> str:
    """Display label; also the deterministic sort key within a ring."""
    name = (entity.name or "").strip()
    if entity.type == "PACKAGE":
        base = name or entity.key
        return f"{base} {entity.version}".strip() if entity.version else base
    if entity.type == "VULNERABILITY":
        return (entity.key or name).strip()
    return name or entity.key


def _severity_rank(label: Optional[str]) -> int:
    """Index of *label* in :data:`db.models.SEVERITY_ORDER` (most severe first)."""
    if label in SEVERITY_ORDER:
        return SEVERITY_ORDER.index(label)
    return len(SEVERITY_ORDER)


def _vulnerability_severity(entity: Entity) -> tuple[Optional[float], str]:
    """``(cvss_score, severity_label)`` of a VULNERABILITY entity, from its attributes."""
    attrs = _attrs(entity)
    score = _float_attr(attrs, "cvss_score", "cvss")
    label = str(
        attrs.get("severity_label") or attrs.get("severity") or severity_from_score(score)
    ).upper()
    if label not in SEVERITY_ORDER:
        label = "UNKNOWN"
    return score, label


def _package_radius(exposure: int) -> float:
    return PACKAGE_BASE_RADIUS + PACKAGE_RADIUS_STEP * min(exposure, PACKAGE_EXPOSURE_CAP)


def _vulnerability_radius(cvss: Optional[float]) -> float:
    if cvss is None:
        return VULNERABILITY_MIN_RADIUS
    return max(VULNERABILITY_MIN_RADIUS, round(cvss * VULNERABILITY_RADIUS_FACTOR, 2))


def build_graph(session: Session, scan_id: Any) -> dict[str, Any]:
    """Build the radial blast-radius payload for one scan.

    Raises :class:`ScanNotFound` for an unknown or malformed scan id.
    """
    identifier = _as_uuid(scan_id)
    if identifier is None:
        raise ScanNotFound(f"scan '{scan_id}' was not found")
    scan = session.get(Scan, identifier)
    if scan is None:
        raise ScanNotFound(f"scan '{scan_id}' was not found")

    entities = list(session.scalars(select(Entity).where(Entity.scan_id == identifier)).all())
    links = list(session.scalars(select(Link).where(Link.scan_id == identifier)).all())
    findings = list(session.scalars(select(Finding).where(Finding.scan_id == identifier)).all())

    by_id: dict[uuid.UUID, Entity] = {entity.id: entity for entity in entities}

    # Exposure relationships, taken from findings first and from AFFECTED_BY links as a
    # structural backstop (a link always exists for every finding, never the other way).
    package_to_vulns: dict[uuid.UUID, set[uuid.UUID]] = {}
    vuln_to_packages: dict[uuid.UUID, set[uuid.UUID]] = {}
    finding_ids: dict[uuid.UUID, list[str]] = {}
    reachability: dict[uuid.UUID, list[bool]] = {}

    for finding in findings:
        package_id = finding.package_entity_id
        vuln_id = finding.vulnerability_entity_id
        flag = bool(getattr(finding, "is_reachable", True))
        reachability.setdefault(package_id, []).append(flag)
        reachability.setdefault(vuln_id, []).append(flag)
        if package_id in by_id and vuln_id in by_id:
            package_to_vulns.setdefault(package_id, set()).add(vuln_id)
            vuln_to_packages.setdefault(vuln_id, set()).add(package_id)
        for owner in (package_id, vuln_id):
            if owner in by_id:
                finding_ids.setdefault(owner, []).append(str(finding.id))

    for link in links:
        if link.type != "AFFECTED_BY":
            continue
        source = by_id.get(link.source_id)
        target = by_id.get(link.target_id)
        if source is None or target is None:
            continue
        if source.type == "PACKAGE" and target.type == "VULNERABILITY":
            package_to_vulns.setdefault(source.id, set()).add(target.id)
            vuln_to_packages.setdefault(target.id, set()).add(source.id)

    for owner in finding_ids:
        finding_ids[owner] = sorted(set(finding_ids[owner]))

    vulnerable_packages = {
        package_id for package_id, vulns in package_to_vulns.items() if vulns
    }

    # --- nodes -------------------------------------------------------------------------
    nodes: list[dict[str, Any]] = []
    severity_histogram = {label: 0 for label in SEVERITY_ORDER}
    package_count = 0
    unresolved_count = 0
    vulnerability_count = 0

    for entity in entities:
        attrs = _attrs(entity)
        ring = RING_BY_TYPE.get(entity.type, 1)
        label = _label(entity)
        node: dict[str, Any] = {
            "id": str(entity.id),
            "type": entity.type,
            "key": entity.key,
            "label": label,
            "ring": ring,
            "radius": PROJECT_RADIUS,
            "severity": None,
            "cvss": None,
            "version": entity.version,
            "status": None,
            "direct_exposure_count": 0,
            "source_ids": [],
            "finding_ids": finding_ids.get(entity.id, []),
            "is_reachable": None,
        }
        flags = reachability.get(entity.id)

        if entity.type == "PACKAGE":
            node["is_reachable"] = any(flags) if flags else None
            package_count += 1
            status = attrs.get("status")
            node["status"] = str(status) if status else None
            if node["status"] == "UNRESOLVED":
                unresolved_count += 1
            exposure = len(package_to_vulns.get(entity.id, set()))
            node["direct_exposure_count"] = exposure
            node["radius"] = _package_radius(exposure)
            exposures = [
                (score, label)
                for score, label in (
                    _vulnerability_severity(by_id[vuln_id])
                    for vuln_id in sorted(package_to_vulns.get(entity.id, set()), key=str)
                    if vuln_id in by_id
                )
            ]
            if exposures:
                worst = max(
                    exposures,
                    key=lambda pair: (
                        pair[0] if pair[0] is not None else -1.0,
                        -_severity_rank(pair[1]),
                    ),
                )
                node["cvss"] = worst[0]
                node["severity"] = worst[1]
            elif node["status"] == "UNRESOLVED":
                node["severity"] = "UNKNOWN"
            else:
                node["severity"] = "NONE"
            node["source_ids"] = _str_list(attrs.get("source_ids"))

        elif entity.type == "VULNERABILITY":
            vulnerability_count += 1
            node["is_reachable"] = any(flags) if flags else None
            score, label_value = _vulnerability_severity(entity)
            severity_histogram[label_value] += 1
            node["cvss"] = score
            node["severity"] = label_value
            node["radius"] = _vulnerability_radius(score)
            node["direct_exposure_count"] = len(vuln_to_packages.get(entity.id, set()))
            node["source_ids"] = _str_list(attrs.get("source_ids")) or [entity.key]

        else:  # PROJECT (ring 0)
            node["direct_exposure_count"] = len(vulnerable_packages)
            node["source_ids"] = _str_list(attrs.get("source_ids"))

        nodes.append(node)

    nodes.sort(key=lambda item: (item["ring"], item["label"], item["id"]))

    # --- links -------------------------------------------------------------------------
    label_by_id = {node["id"]: node["label"] for node in nodes}
    payload_links: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for link in links:
        source = str(link.source_id)
        target = str(link.target_id)
        if source not in label_by_id or target not in label_by_id:
            continue
        key = (source, target, link.type)
        if key in seen:
            continue
        seen.add(key)
        payload_links.append({"source": source, "target": target, "type": link.type})

    payload_links.sort(
        key=lambda item: (
            label_by_id[item["source"]],
            label_by_id[item["target"]],
            item["type"],
        )
    )

    return {
        "scan_id": str(scan.id),
        "summary": {
            "packages": package_count,
            "vulnerable_packages": len(vulnerable_packages),
            "vulnerabilities": vulnerability_count,
            "findings": len(findings),
            "unresolved": unresolved_count,
            "severity": {label: severity_histogram[label] for label in SEVERITY_ORDER},
        },
        "nodes": nodes,
        "links": payload_links,
    }
