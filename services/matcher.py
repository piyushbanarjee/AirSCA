"""Deterministic advisory matching.

Pinned packages are correlated against the locally imported catalog
(``advisory_packages`` joined to ``advisories``) by PEP 503 canonical name, and the pinned
version is compared against each OSV range interval with
:class:`packaging.version.Version`.

Rules, in full:

* only ``PINNED`` packages are matched - an ``UNRESOLVED`` requirement is never matched and
  is never reported as safe;
* an interval opened by ``introduced`` is closed by ``fixed`` (exclusive upper bound) or by
  ``last_affected`` (inclusive upper bound), and is otherwise unbounded;
* ``introduced: "0"`` means "from the beginning of time";
* a version listed verbatim in ``versions`` is affected;
* an unparseable bound never raises: the interval is skipped and a warning is returned.

The module is pure: a session and parsed packages go in, data comes out. Nothing here
depends on the LLM.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Sequence

from packaging.version import InvalidVersion, Version
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from db.models import Advisory, AdvisoryPackage, severity_from_score
from services.parser import STATUS_PINNED, ParsedPackage, canonical_name

__all__ = ["MatchResult", "match_packages", "version_is_affected"]


@dataclass
class MatchResult:
    """One advisory that demonstrably affects one pinned package version."""

    advisory_id: uuid.UUID
    osv_id: str
    norm_name: str
    matched_version: str
    explanation: str
    fixed_versions: list[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    severity_label: str = "UNKNOWN"
    summary: str = ""
    details: str = ""
    aliases: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable view of the match."""
        return {
            "advisory_id": str(self.advisory_id),
            "osv_id": self.osv_id,
            "norm_name": self.norm_name,
            "matched_version": self.matched_version,
            "explanation": self.explanation,
            "fixed_versions": list(self.fixed_versions),
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "severity_label": self.severity_label,
            "summary": self.summary,
            "details": self.details,
            "aliases": list(self.aliases),
        }


@dataclass
class _Interval:
    """A half-open (``fixed``) or closed (``last_affected``) affected version interval."""

    introduced: str
    upper: Optional[str] = None
    upper_kind: Optional[str] = None  # "fixed" | "last_affected" | None

    def describe(self) -> str:
        parts = [f">= {self.introduced}"]
        if self.upper is not None and self.upper_kind == "fixed":
            parts.append(f"< {self.upper}")
        elif self.upper is not None and self.upper_kind == "last_affected":
            parts.append(f"<= {self.upper}")
        return ", ".join(parts)


def _coerce_version(text: Any) -> Optional[Version]:
    """Parse *text* into a :class:`Version`, or ``None`` when it is unusable."""
    if text is None:
        return None
    try:
        return Version(str(text).strip())
    except (InvalidVersion, TypeError, ValueError):
        return None


def _iter_events(range_entry: Any) -> list[dict[str, Any]]:
    """Return the event list of an OSV range entry, tolerating malformed shapes."""
    if not isinstance(range_entry, dict):
        return []
    events = range_entry.get("events")
    if not isinstance(events, list):
        return []
    return [event for event in events if isinstance(event, dict)]


#: OSV range types whose events are version strings; ``GIT`` ranges hold commit hashes.
_VERSION_RANGE_TYPES = frozenset({"ECOSYSTEM", "SEMVER"})
_KIND_ORDER = {"introduced": 0, "last_affected": 1, "fixed": 2}


def _is_version_range(range_entry: Any) -> bool:
    """True for ECOSYSTEM/SEMVER ranges; a range without ``type`` counts as ECOSYSTEM."""
    if not isinstance(range_entry, dict):
        return False
    range_type = range_entry.get("type")
    if range_type in (None, ""):
        return True
    return str(range_type).strip().upper() in _VERSION_RANGE_TYPES


def _document_order_intervals(range_entry: Any) -> list[_Interval]:
    """Pair events in document order (fallback when a bound cannot be sorted)."""
    intervals: list[_Interval] = []
    current: Optional[_Interval] = None
    for event in _iter_events(range_entry):
        if "introduced" in event:
            if current is not None:
                intervals.append(current)
            current = _Interval(introduced=str(event.get("introduced") or "0"))
            continue
        for kind in ("fixed", "last_affected"):
            if kind in event:
                if current is None:
                    current = _Interval(introduced="0")
                current.upper = str(event.get(kind))
                current.upper_kind = kind
                intervals.append(current)
                current = None
                break
    if current is not None:
        intervals.append(current)
    return intervals


def _sorted_intervals(range_entry: Any) -> Optional[list[_Interval]]:
    """Intervals from events sorted by version, per the OSV specification.

    Returns ``None`` when any bound is not a parseable version.
    """
    parsed: list[tuple[Version, int, str, str]] = []
    for event in _iter_events(range_entry):
        for kind in ("introduced", "fixed", "last_affected"):
            if kind not in event:
                continue
            text = str(event.get(kind) or ("0" if kind == "introduced" else ""))
            bound = _coerce_version(text)
            if bound is None:
                return None
            parsed.append((bound, _KIND_ORDER[kind], kind, text))
    parsed.sort(key=lambda item: (item[0], item[1]))
    intervals: list[_Interval] = []
    current: Optional[_Interval] = None
    for _bound, _order, kind, text in parsed:
        if kind == "introduced":
            if current is None:
                current = _Interval(introduced=text)
            continue
        if current is None:
            continue
        current.upper = text
        current.upper_kind = kind
        intervals.append(current)
        current = None
    if current is not None:
        intervals.append(current)
    return intervals


def _intervals(ranges: Any) -> list[_Interval]:
    """Flatten OSV ``ranges`` into affected intervals.

    Non-version ranges (``GIT``) are ignored. Events are sorted by version when every bound
    parses; otherwise the range falls back to document-order pairing so that a partly
    broken range still reports what it can.
    """
    intervals: list[_Interval] = []
    if not isinstance(ranges, list):
        return intervals
    for range_entry in ranges:
        if not _is_version_range(range_entry):
            continue
        ordered = _sorted_intervals(range_entry)
        intervals.extend(ordered if ordered is not None else _document_order_intervals(range_entry))
    return intervals

def version_is_affected(
    version: Version, ranges: Any, versions: Any
) -> tuple[bool, Optional[str], list[str]]:
    """Decide whether *version* falls inside an advisory's affected set.

    Returns ``(affected, interval_description, warnings)``. ``interval_description`` is the
    human-readable interval that matched (or ``"explicit version list"``), and *warnings*
    names every interval that had to be skipped because a bound was not PEP 440 parseable.
    """
    warnings: list[str] = []

    explicit = versions if isinstance(versions, list) else []
    for candidate in explicit:
        parsed = _coerce_version(candidate)
        if parsed is not None and parsed == version:
            return True, "explicit version list", warnings
        if parsed is None and candidate is not None:
            warnings.append(f"unparseable version '{candidate}' in the explicit version list")

    for interval in _intervals(ranges):
        lower = _coerce_version(interval.introduced)
        if lower is None:
            warnings.append(
                f"unparseable 'introduced' bound '{interval.introduced}' - interval skipped"
            )
            continue
        if interval.upper is None:
            if version >= lower:
                return True, interval.describe(), warnings
            continue
        upper = _coerce_version(interval.upper)
        if upper is None:
            warnings.append(
                f"unparseable '{interval.upper_kind}' bound '{interval.upper}' - "
                "interval skipped"
            )
            continue
        if interval.upper_kind == "fixed":
            if lower <= version < upper:
                return True, interval.describe(), warnings
        elif lower <= version <= upper:
            return True, interval.describe(), warnings

    return False, None, warnings


def _fixed_versions(ranges: Any) -> list[str]:
    """Every ``fixed`` bound of an advisory package, ascending, minimum first."""
    collected: dict[Version, str] = {}
    for interval in _intervals(ranges):
        if interval.upper_kind != "fixed" or interval.upper is None:
            continue
        parsed = _coerce_version(interval.upper)
        if parsed is None:
            continue
        collected.setdefault(parsed, str(interval.upper))
    return [collected[key] for key in sorted(collected)]


def _load_catalog(
    session: Session, norm_names: Sequence[str], ecosystems: Optional[Sequence[str]]
) -> dict[str, list[tuple[AdvisoryPackage, Advisory]]]:
    """One query: every advisory package for the requested canonical names."""
    statement = (
        select(AdvisoryPackage, Advisory)
        .join(Advisory, Advisory.id == AdvisoryPackage.advisory_id)
        .where(AdvisoryPackage.norm_name.in_(list(norm_names)))
        # Withdrawn OSV advisories and rejected NVD CVEs are never live vulnerabilities.
        .where(Advisory.raw["withdrawn"].astext.is_(None))
        .where(
            func.coalesce(
                Advisory.raw["cve"]["vulnStatus"].astext,
                Advisory.raw["vulnStatus"].astext,
                "",
            )
            != "Rejected"
        )
    )
    if ecosystems:
        statement = statement.where(AdvisoryPackage.ecosystem.in_(list(ecosystems)))
    catalog: dict[str, list[tuple[AdvisoryPackage, Advisory]]] = {}
    for advisory_package, advisory in session.execute(statement).all():
        catalog.setdefault(advisory_package.norm_name, []).append((advisory_package, advisory))
    return catalog


def match_packages(
    session: Session,
    packages: Iterable[ParsedPackage],
    ecosystems: Optional[Sequence[str]] = None,
) -> tuple[dict[str, list[MatchResult]], list[str]]:
    """Match pinned packages against the local catalog.

    Returns ``(matches, warnings)`` where *matches* maps a canonical package name onto the
    advisories affecting the pinned version, ordered most severe first, and *warnings*
    carries every degradation encountered (unparseable pins, unusable range bounds).

    Only ``PINNED`` packages are considered. ``ecosystems`` optionally restricts the catalog
    rows consulted; by default every ecosystem is consulted, because an NVD-derived record
    carries no PyPI ecosystem marker.
    """
    pinned: list[ParsedPackage] = []
    warnings: list[str] = []

    for package in packages:
        if package.status != STATUS_PINNED or not package.version:
            continue
        if not package.norm_name:
            continue
        pinned.append(package)

    if not pinned:
        return {}, warnings

    norm_names = sorted({package.norm_name for package in pinned})
    catalog = _load_catalog(session, norm_names, ecosystems)
    if not catalog:
        return {}, warnings

    matches: dict[str, list[MatchResult]] = {}
    collected: dict[str, dict[tuple[uuid.UUID, str], MatchResult]] = {}
    seen_warnings: set[str] = set()

    def warn(message: str) -> None:
        if message not in seen_warnings:
            seen_warnings.add(message)
            warnings.append(message)

    for package in pinned:
        norm_name = canonical_name(package.norm_name)
        candidates = catalog.get(norm_name)
        if not candidates:
            continue
        version = _coerce_version(package.version)
        if version is None:
            warn(
                f"{norm_name}: pinned version '{package.version}' is not a valid PEP 440 "
                "version - the package was not matched"
            )
            continue

        collected.setdefault(norm_name, {})
        best: dict[uuid.UUID, MatchResult] = {}
        for advisory_package, advisory in candidates:
            affected, description, range_warnings = version_is_affected(
                version, advisory_package.ranges, advisory_package.versions
            )
            for message in range_warnings:
                warn(f"advisory {advisory.osv_id} ({norm_name}): {message}")
            if not affected:
                continue
            fixed = _fixed_versions(advisory_package.ranges)
            explanation = _explain(norm_name, package.version, description, fixed)
            score = _as_float(advisory.cvss_score)
            result = MatchResult(
                advisory_id=advisory.id,
                osv_id=advisory.osv_id,
                norm_name=norm_name,
                matched_version=str(package.version),
                explanation=explanation,
                fixed_versions=fixed,
                cvss_score=score,
                cvss_vector=advisory.cvss_vector,
                severity_label=advisory.severity_label or severity_from_score(score),
                summary=advisory.summary or "",
                details=advisory.details or "",
                aliases=_as_str_list(advisory.aliases),
            )
            previous = best.get(advisory.id)
            if previous is None or len(result.fixed_versions) > len(previous.fixed_versions):
                best[advisory.id] = result

        # Every pinned line contributes: two pins of one distribution at different versions
        # must both keep their findings (the later line must not overwrite the earlier).
        for result in best.values():
            key = (result.advisory_id, result.matched_version)
            if key not in collected[norm_name]:
                collected[norm_name][key] = result

    for norm_name, by_key in collected.items():
        if by_key:
            matches[norm_name] = sorted(
                by_key.values(),
                key=lambda item: (
                    -(item.cvss_score if item.cvss_score is not None else -1.0),
                    item.osv_id,
                    _coerce_version(item.matched_version) or Version("0"),
                ),
            )

    return matches, warnings


def _explain(
    norm_name: str, version: str, description: Optional[str], fixed: list[str]
) -> str:
    """Build the operator-facing explanation stored on the finding."""
    if description == "explicit version list":
        detail = "this version is listed as affected by the advisory"
    elif description:
        detail = description
    else:
        detail = "the advisory covers this version"
    explanation = f"{norm_name} {version} is affected: {detail}"
    if fixed:
        explanation += f" (fixed in {fixed[0]})"
    return explanation


def _as_float(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _as_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if item is not None]
