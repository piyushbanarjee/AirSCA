"""Alias-aware vulnerability deduplication.

One real-world vulnerability is frequently published three times: as a ``GHSA-*`` advisory,
as a ``PYSEC-*`` advisory and as a ``CVE-*`` record, each listing the others in its
``aliases``. Rendering three nodes for one vulnerability inflates the blast radius, so the
records are collapsed with a Union-Find over the union of every identifier (``osv_id`` plus
every alias) and one :class:`VulnGroup` is emitted per connected component.

Canonical key preference: ``CVE-*`` > ``GHSA-*`` > ``PYSEC-*`` > lexicographically smallest.
The group score is the maximum CVSS base score among the members, and the severity label is
derived from that score with the single shared band helper.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional

from db.models import severity_from_score

__all__ = ["VulnGroup", "group_advisories", "canonical_key_for", "UnionFind"]

#: Sort/preference rank of an identifier namespace. Lower wins.
_ID_RANK: tuple[tuple[str, int], ...] = (("CVE-", 0), ("GHSA-", 1), ("PYSEC-", 2))
_UNRANKED = 3


@dataclass
class VulnGroup:
    """One deduplicated vulnerability, assembled from one or more advisory records."""

    canonical_key: str
    source_ids: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    severity_label: str = "UNKNOWN"
    summary: str = ""
    advisory_ids: list[uuid.UUID] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable view, used for VULNERABILITY entity attributes."""
        return {
            "canonical_key": self.canonical_key,
            "source_ids": list(self.source_ids),
            "aliases": list(self.aliases),
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "severity_label": self.severity_label,
            "summary": self.summary,
            "advisory_ids": [str(value) for value in self.advisory_ids],
        }


class UnionFind:
    """Minimal disjoint-set forest over string identifiers."""

    def __init__(self) -> None:
        self._parent: dict[str, str] = {}
        self._rank: dict[str, int] = {}

    def add(self, item: str) -> str:
        """Register *item* (case-insensitively) if unknown and return its root."""
        item = item.upper()
        if item not in self._parent:
            self._parent[item] = item
            self._rank[item] = 0
        return self.find(item)

    def find(self, item: str) -> str:
        """Return the representative of *item*, compressing the path on the way."""
        item = item.upper()
        root = self._parent.setdefault(item, item)
        self._rank.setdefault(item, 0)
        while root != self._parent[root]:
            self._parent[root] = self._parent[self._parent[root]]
            root = self._parent[root]
        self._parent[item] = root
        return root

    def union(self, left: str, right: str) -> None:
        """Merge the sets containing *left* and *right*."""
        left_root = self.add(left)
        right_root = self.add(right)
        if left_root == right_root:
            return
        if self._rank[left_root] < self._rank[right_root]:
            left_root, right_root = right_root, left_root
        self._parent[right_root] = left_root
        if self._rank[left_root] == self._rank[right_root]:
            self._rank[left_root] += 1


def _rank(identifier: str) -> int:
    upper = identifier.upper()
    for prefix, rank in _ID_RANK:
        if upper.startswith(prefix):
            return rank
    return _UNRANKED


def _sort_key(identifier: str) -> tuple[int, str]:
    return _rank(identifier), identifier


def canonical_key_for(identifiers: Iterable[str]) -> str:
    """Pick the canonical identifier of a group: CVE, then GHSA, then PYSEC, then lowest."""
    candidates = sorted({str(value) for value in identifiers if value}, key=_sort_key)
    return candidates[0] if candidates else ""


def _field(record: Any, name: str, *fallbacks: str) -> Any:
    """Read *name* from a mapping or an object, trying *fallbacks* in order."""
    for key in (name, *fallbacks):
        if isinstance(record, Mapping):
            if key in record:
                return record[key]
        elif hasattr(record, key):
            return getattr(record, key)
    return None


def _identifier(record: Any) -> str:
    value = _field(record, "osv_id", "id")
    return str(value).strip() if value else ""


def _aliases(record: Any) -> list[str]:
    value = _field(record, "aliases")
    if not isinstance(value, (list, tuple, set)):
        return []
    return [str(item).strip() for item in value if item not in (None, "")]


def _score(record: Any) -> Optional[float]:
    value = _field(record, "cvss_score", "score")
    if value is None:
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if score != score:  # NaN
        return None
    return score


def _advisory_id(record: Any) -> Optional[uuid.UUID]:
    value = _field(record, "advisory_id", "id")
    if isinstance(value, uuid.UUID):
        return value
    if value is None:
        return None
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def group_advisories(records: Iterable[Any]) -> list[VulnGroup]:
    """Collapse advisory records into one :class:`VulnGroup` per real vulnerability.

    *records* may be :class:`~services.matcher.MatchResult` instances, ORM advisories or
    plain mappings; each must expose ``osv_id`` (or ``id``), ``aliases``, ``cvss_score``,
    ``cvss_vector``, ``summary`` and ``advisory_id`` (or ``id``).

    ``source_ids`` is every identifier that contributed to the group - the members' own
    ``osv_id`` values plus every alias they declared - so provenance survives the collapse.
    ``aliases`` is the same set minus the canonical key. The returned list is ordered most
    severe first, ties broken by canonical key.
    """
    deduped: dict[str, Any] = {}
    order: list[str] = []
    union = UnionFind()

    for record in records:
        identifier = _identifier(record)
        if not identifier:
            continue
        if identifier not in deduped:
            deduped[identifier] = record
            order.append(identifier)
        union.add(identifier)
        for alias in _aliases(record):
            union.union(identifier, alias)

    components: dict[str, list[str]] = {}
    for identifier in order:
        components.setdefault(union.find(identifier), []).append(identifier)

    groups: list[VulnGroup] = []
    for member_ids in components.values():
        members = [deduped[identifier] for identifier in member_ids]
        identifiers: set[str] = set()
        for identifier, record in zip(member_ids, members):
            identifiers.add(identifier)
            identifiers.update(_aliases(record))
        identifiers.discard("")
        # Identifiers differing only in case are one identifier; keep the first spelling.
        seen_upper: dict[str, str] = {}
        for value in sorted(identifiers):
            seen_upper.setdefault(value.upper(), value)
        identifiers = set(seen_upper.values())

        canonical = canonical_key_for(identifiers)
        source_ids = sorted(identifiers, key=_sort_key)
        aliases = [value for value in source_ids if value != canonical]

        ranked_members = sorted(
            zip(member_ids, members),
            key=lambda pair: (
                -(_score(pair[1]) if _score(pair[1]) is not None else -1.0),
                _sort_key(pair[0]),
            ),
        )
        lead_id, lead = ranked_members[0]
        score = _score(lead)
        vector = _field(lead, "cvss_vector")
        summary = _field(lead, "summary") or ""
        if not summary:
            for _identifier_text, member in ranked_members:
                candidate = _field(member, "summary") or ""
                if candidate:
                    summary = candidate
                    break

        advisory_ids: list[uuid.UUID] = []
        for _identifier_text, member in ranked_members:
            advisory_id = _advisory_id(member)
            if advisory_id is not None and advisory_id not in advisory_ids:
                advisory_ids.append(advisory_id)

        groups.append(
            VulnGroup(
                canonical_key=canonical or lead_id,
                source_ids=source_ids,
                aliases=aliases,
                cvss_score=score,
                cvss_vector=str(vector) if vector else None,
                severity_label=severity_from_score(score),
                summary=str(summary),
                advisory_ids=advisory_ids,
            )
        )

    groups.sort(
        key=lambda group: (
            -(group.cvss_score if group.cvss_score is not None else -1.0),
            _sort_key(group.canonical_key),
        )
    )
    return groups
