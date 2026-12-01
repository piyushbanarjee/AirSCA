"""Offline catalog importer.

Reads a ZIP archive of OSV and/or NVD JSON records from ``DATASETS_DIR`` and upserts it into
``advisories`` / ``advisory_packages``. Nothing is downloaded and nothing is extracted to
disk: entries are decoded in memory, so the archive can never write outside the dataset
directory.

Safety posture
--------------
* the archive path is confined to ``DATASETS_DIR``: absolute paths, ``..`` segments and
  anything that escapes after :meth:`pathlib.Path.resolve` are refused;
* every entry name is checked for zip-slip (absolute names, ``..`` segments, drive letters)
  and refused entries are counted and reported rather than processed;
* zip-bomb limits: 32 MB uncompressed per entry and a 200:1 overall compression ratio;
* every record is persisted inside its own ``SAVEPOINT``, so one malformed record increments
  ``records_failed`` instead of aborting the import;
* a ``catalog_imports`` row is always written with the archive SHA-256 and the three counts.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Iterable, Iterator, Optional

import ijson
from cvss import CVSS2, CVSS3, CVSS4
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from core.config import get_settings
from db.models import Advisory, AdvisoryPackage, CatalogImport, severity_from_score
from services.parser import canonical_name

__all__ = [
    "ArchiveNotFound",
    "UnsafeArchivePath",
    "CatalogImportResult",
    "MAX_ENTRY_BYTES",
    "MAX_COMPRESSION_RATIO",
    "MAX_TOTAL_UNCOMPRESSED_BYTES",
    "MAX_ENTRY_RECORDS",
    "COMMIT_BATCH_SIZE",
    "resolve_archive_path",
    "list_archives",
    "cvss_base_score",
    "normalise_record",
    "import_archive",
]

#: Per-entry uncompressed size cap.
MAX_ENTRY_BYTES = 32 * 1024 * 1024

#: Overall uncompressed:compressed ratio cap for the whole archive.
MAX_COMPRESSION_RATIO = 200

#: Cumulative cap on the real uncompressed bytes streamed across the whole archive. Large
#: single-file NVD yearly feeds (~300 MB each) are allowed, but a many-entry archive cannot
#: evade the per-entry cap by stacking entries past this ceiling.
MAX_TOTAL_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024

#: Maximum number of records produced from a single streamed array entry.
MAX_ENTRY_RECORDS = 500_000

#: Ratio checking only kicks in once the archive claims to expand beyond this size.
RATIO_FLOOR_BYTES = 8 * 1024 * 1024

#: Records persisted between commits.
COMMIT_BATCH_SIZE = 500

#: Maximum number of warnings kept on the result (an archive of broken records must not
#: produce an unbounded JSON response).
MAX_WARNINGS = 50


class ArchiveNotFound(FileNotFoundError):
    """The requested archive does not exist inside ``DATASETS_DIR`` (API maps to 404)."""


class UnsafeArchivePath(ValueError):
    """The requested archive path escapes ``DATASETS_DIR`` (API maps to 400)."""


@dataclass
class CatalogImportResult:
    """Outcome of one archive import, mirroring the ``catalog_imports`` row."""

    source: str
    sha256: str
    status: str
    records_imported: int = 0
    records_skipped: int = 0
    records_failed: int = 0
    warnings: list[str] = field(default_factory=list)
    id: Optional[uuid.UUID] = None
    created_at: Optional[datetime] = None

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable view of the import result."""
        return {
            "id": str(self.id) if self.id is not None else None,
            "source": self.source,
            "sha256": self.sha256,
            "status": self.status,
            "records_imported": self.records_imported,
            "records_skipped": self.records_skipped,
            "records_failed": self.records_failed,
            "warnings": list(self.warnings),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


# --- path confinement ------------------------------------------------------------------


def resolve_archive_path(name: Any) -> Path:
    """Resolve *name* to a real file inside ``DATASETS_DIR``.

    *name* must be a plain filename or a path relative to ``DATASETS_DIR``. Absolute paths
    and ``..`` segments are refused with :class:`UnsafeArchivePath`; a confined path that
    does not exist raises :class:`ArchiveNotFound`.
    """
    if name is None or not str(name).strip():
        raise UnsafeArchivePath("no archive name was supplied")

    text = str(name).strip().replace("\\", "/")
    candidate = PurePosixPath(text)
    if candidate.is_absolute() or PureWindowsPath(str(name)).is_absolute():
        raise UnsafeArchivePath(
            "absolute paths are not accepted; supply a filename relative to the datasets "
            "directory"
        )
    if any(part == ".." for part in candidate.parts):
        raise UnsafeArchivePath("path traversal ('..') is not permitted in an archive name")

    datasets_dir = Path(get_settings().DATASETS_DIR).resolve()
    resolved = (datasets_dir / candidate).resolve()
    if resolved != datasets_dir and datasets_dir not in resolved.parents:
        raise UnsafeArchivePath(
            f"'{name}' resolves outside the datasets directory and was refused"
        )
    if not resolved.is_file():
        raise ArchiveNotFound(f"archive '{name}' was not found in {datasets_dir}")
    return resolved


def list_archives() -> list[dict[str, Any]]:
    """Every ZIP archive currently sitting in ``DATASETS_DIR``, newest first."""
    datasets_dir = Path(get_settings().DATASETS_DIR)
    if not datasets_dir.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    for path in sorted(datasets_dir.glob("*.zip")):
        try:
            stat = path.stat()
        except OSError:
            continue
        entries.append(
            {
                "filename": path.name,
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
            }
        )
    entries.sort(key=lambda item: (item["modified_at"], item["filename"]), reverse=True)
    return entries


def _sha256_of_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _entry_is_safe(entry_name: str) -> bool:
    """Reject zip-slip style entry names before the entry is ever read."""
    if not entry_name:
        return False
    normalised = entry_name.replace("\\", "/")
    if normalised.startswith("/"):
        return False
    if PureWindowsPath(entry_name).is_absolute():
        return False
    parts = PurePosixPath(normalised).parts
    if any(part == ".." for part in parts):
        return False
    return True


# --- CVSS ------------------------------------------------------------------------------


def cvss_base_score(vector: Any) -> tuple[Optional[float], Optional[str]]:
    """Compute the base score of a CVSS vector string.

    CVSS v4, v3.x and v2 are all attempted; the first parser that accepts the vector wins.
    Returns ``(score, normalised_vector)`` or ``(None, None)``.
    """
    if not vector or not isinstance(vector, str):
        return None, None
    text = vector.strip()
    if not text:
        return None, None

    upper = text.upper()
    if upper.startswith("CVSS:4"):
        order = (CVSS4, CVSS3, CVSS2)
    elif upper.startswith("CVSS:3"):
        order = (CVSS3, CVSS4, CVSS2)
    elif upper.startswith("CVSS:2") or upper.startswith("AV:"):
        order = (CVSS2, CVSS3, CVSS4)
    else:
        order = (CVSS3, CVSS4, CVSS2)

    for parser in order:
        try:
            parsed = parser(text)
            score = float(parsed.base_score)
        except Exception:  # noqa: BLE001 - any malformed vector must degrade, not raise
            continue
        return score, text
    return None, text


def _numeric_score(value: Any) -> Optional[float]:
    """Interpret a numeric CVSS score supplied instead of (or next to) a vector."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        score = float(value)
    elif isinstance(value, str):
        try:
            score = float(value.strip())
        except (TypeError, ValueError):
            return None
    else:
        return None
    if score != score or score < 0 or score > 10:
        return None
    return score


# --- record normalisation --------------------------------------------------------------


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _merge_packages(
    buckets: dict[tuple[str, str], dict[str, Any]],
    ecosystem: str,
    name: str,
    ranges: Any,
    versions: Any,
) -> None:
    """Accumulate an affected-package block, merging duplicate ecosystem/name pairs."""
    norm_name = canonical_name(name)
    if not norm_name:
        return
    key = (str(ecosystem or ""), norm_name)
    bucket = buckets.setdefault(
        key,
        {"ecosystem": str(ecosystem or "unknown"), "norm_name": norm_name, "ranges": [], "versions": []},
    )
    if isinstance(ranges, list):
        for entry in ranges:
            if isinstance(entry, dict) and entry not in bucket["ranges"]:
                bucket["ranges"].append(entry)
    if isinstance(versions, list):
        for entry in versions:
            if entry is None:
                continue
            text = str(entry)
            if text not in bucket["versions"]:
                bucket["versions"].append(text)


def _osv_severity(record: dict[str, Any]) -> tuple[Optional[float], Optional[str]]:
    """Best CVSS score/vector of a native OSV record."""
    best_score: Optional[float] = None
    best_vector: Optional[str] = None

    severities = record.get("severity")
    candidates: list[Any] = []
    if isinstance(severities, list):
        candidates.extend(severities)
    database_specific = record.get("database_specific")
    if isinstance(database_specific, dict):
        for key in ("cvss", "severity"):
            value = database_specific.get(key)
            if isinstance(value, dict):
                candidates.append(value)

    for entry in candidates:
        if isinstance(entry, str):
            raw_score: Any = entry
        elif isinstance(entry, dict):
            raw_score = entry.get("score", entry.get("vectorString", entry.get("vector")))
        else:
            continue
        score, vector = cvss_base_score(raw_score if isinstance(raw_score, str) else None)
        if score is None:
            score = _numeric_score(raw_score)
            if score is not None and isinstance(entry, dict):
                vector = entry.get("vector") or entry.get("vectorString") or None
                vector = str(vector) if vector else None
        if score is None:
            continue
        if best_score is None or score > best_score:
            best_score = score
            best_vector = vector
    return best_score, best_vector


def _normalise_osv(record: dict[str, Any]) -> Optional[dict[str, Any]]:
    osv_id = _text(record.get("id")).strip()
    if not osv_id:
        return None

    aliases_raw = record.get("aliases")
    aliases = (
        [str(alias).strip() for alias in aliases_raw if alias not in (None, "")]
        if isinstance(aliases_raw, list)
        else []
    )

    score, vector = _osv_severity(record)

    buckets: dict[tuple[str, str], dict[str, Any]] = {}
    affected = record.get("affected")
    if isinstance(affected, list):
        for entry in affected:
            if not isinstance(entry, dict):
                continue
            package = entry.get("package")
            if not isinstance(package, dict):
                continue
            _merge_packages(
                buckets,
                _text(package.get("ecosystem")) or "unknown",
                _text(package.get("name")),
                entry.get("ranges"),
                entry.get("versions"),
            )

    return {
        "osv_id": osv_id,
        "aliases": sorted(set(aliases)),
        "summary": _text(record.get("summary")),
        "details": _text(record.get("details")),
        "cvss_score": score,
        "cvss_vector": vector,
        "packages": [buckets[key] for key in sorted(buckets)],
        "raw": record,
    }


_NVD_METRIC_KEYS = (
    "cvssMetricV40",
    "cvssMetricV31",
    "cvssMetricV30",
    "cvssMetricV2",
)


def _nvd_metrics(cve: dict[str, Any]) -> tuple[Optional[float], Optional[str]]:
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None, None
    for key in _NVD_METRIC_KEYS:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            data = entry.get("cvssData")
            if not isinstance(data, dict):
                continue
            vector = data.get("vectorString")
            score, normalised = cvss_base_score(vector)
            if score is None:
                score = _numeric_score(data.get("baseScore"))
                normalised = str(vector) if vector else None
            if score is not None:
                return score, normalised
    return None, None


def _nvd_descriptions(cve: dict[str, Any]) -> tuple[str, str]:
    descriptions = cve.get("descriptions")
    texts: list[str] = []
    if isinstance(descriptions, list):
        for entry in descriptions:
            if isinstance(entry, dict) and str(entry.get("lang", "en")).lower().startswith("en"):
                value = _text(entry.get("value")).strip()
                if value:
                    texts.append(value)
    if not texts:
        legacy = cve.get("description")
        if isinstance(legacy, dict):
            for entry in legacy.get("description_data", []) or []:
                if isinstance(entry, dict):
                    value = _text(entry.get("value")).strip()
                    if value:
                        texts.append(value)
    details = "\n\n".join(texts)
    summary = texts[0] if texts else ""
    if len(summary) > 240:
        summary = summary[:237].rstrip() + "..."
    return summary, details


def _iter_cpe_matches(cve: dict[str, Any]) -> Iterator[dict[str, Any]]:
    configurations = cve.get("configurations")
    if isinstance(configurations, dict):
        configurations = [configurations]
    if not isinstance(configurations, list):
        return
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        nodes = configuration.get("nodes")
        if not isinstance(nodes, list):
            continue
        for node in nodes:
            if not isinstance(node, dict):
                continue
            matches = node.get("cpeMatch")
            if not isinstance(matches, list):
                continue
            for match in matches:
                if isinstance(match, dict):
                    yield match


def _cpe_package(criteria: str) -> tuple[Optional[str], Optional[str]]:
    """Return ``(product, version)`` of an application CPE 2.3 string."""
    if not criteria.startswith("cpe:2.3:"):
        return None, None
    parts = criteria.split(":")
    if len(parts) < 6 or parts[2] != "a":
        return None, None
    product = parts[4]
    version = parts[5]
    if not product or product in ("*", "-"):
        return None, None
    if version in ("*", "-", ""):
        return product, None
    return product, version


def _normalise_nvd(record: dict[str, Any]) -> Optional[dict[str, Any]]:
    cve = record.get("cve") if isinstance(record.get("cve"), dict) else record
    cve_id = _text(cve.get("id")).strip()
    if not cve_id:
        meta = cve.get("CVE_data_meta")
        if isinstance(meta, dict):
            cve_id = _text(meta.get("ID")).strip()
    if not cve_id:
        return None

    score, vector = _nvd_metrics(cve)
    summary, details = _nvd_descriptions(cve)

    buckets: dict[tuple[str, str], dict[str, Any]] = {}
    for match in _iter_cpe_matches(cve):
        if match.get("vulnerable") is False:
            continue  # platform / running-on context, not an affected product
        criteria = _text(match.get("criteria") or match.get("cpe23Uri"))
        product, version = _cpe_package(criteria)
        if not product:
            continue
        events: list[dict[str, str]] = []
        introduced = match.get("versionStartIncluding")
        fixed = match.get("versionEndExcluding")
        last_affected = match.get("versionEndIncluding")
        if introduced or fixed or last_affected:
            events.append({"introduced": _text(introduced) or "0"})
            if fixed:
                events.append({"fixed": _text(fixed)})
            elif last_affected:
                events.append({"last_affected": _text(last_affected)})
        ranges = [{"type": "ECOSYSTEM", "events": events}] if events else []
        _merge_packages(
            buckets,
            "NVD",
            product,
            ranges,
            [version] if version else [],
        )

    return {
        "osv_id": cve_id,
        "aliases": [],
        "summary": summary,
        "details": details,
        "cvss_score": score,
        "cvss_vector": vector,
        "packages": [buckets[key] for key in sorted(buckets)],
        "raw": record,
    }


#: A bare NVD CVE identifier (``CVE-2024-0001``); OSV ids are prefixed (GHSA-/PYSEC-/...).
_BARE_CVE_ID = re.compile(r"^CVE-\d{4}-\d+$")

#: Top-level keys that only appear on NVD API 2.0 CVE objects, never on OSV records.
_NVD_ONLY_KEYS = ("metrics", "configurations", "vulnStatus", "sourceIdentifier", "weaknesses")


def _is_nvd_record(record: dict[str, Any]) -> bool:
    """True when *record* is an NVD CVE object (wrapped or flat NVD API 2.0 shape).

    Flat NVD 2.0 records carry no ``cve`` wrapper and may have a top-level ``affected`` key,
    so they are distinguished from OSV by their bare ``CVE-...`` id combined with NVD-only
    top-level keys, or by those NVD-only keys alone.
    """
    if isinstance(record.get("cve"), dict) or "CVE_data_meta" in record:
        return True
    has_nvd_only = any(key in record for key in _NVD_ONLY_KEYS)
    cve_id = record.get("id")
    if isinstance(cve_id, str) and _BARE_CVE_ID.match(cve_id) and has_nvd_only:
        return True
    if record.get("metrics") or record.get("vulnStatus") or record.get("configurations"):
        return True
    return False


def _is_osv_record(record: dict[str, Any]) -> bool:
    """True when *record* carries OSV markers (and is not an NVD record)."""
    osv_id = record.get("id")
    if isinstance(osv_id, str) and osv_id.strip() and not _BARE_CVE_ID.match(osv_id):
        return True
    if record.get("aliases"):
        return True
    affected = record.get("affected")
    if isinstance(affected, list) and affected and isinstance(affected[0], dict):
        if isinstance(affected[0].get("package"), dict):
            return True
    return False


def normalise_record(record: Any) -> Optional[dict[str, Any]]:
    """Normalise one OSV or NVD record into the shape persisted by the importer.

    Returns ``None`` when the object carries no usable identifier.

    NVD is detected first: flat NVD API 2.0 records have no ``cve`` wrapper and may carry a
    top-level ``affected`` key, so a bare ``CVE-...`` id plus NVD-only keys (``metrics``,
    ``configurations``, ``vulnStatus``, ``sourceIdentifier``, ``weaknesses``) routes them to
    the NVD normaliser rather than letting the OSV branch grab them.
    """
    if not isinstance(record, dict):
        return None
    if _is_nvd_record(record):
        return _normalise_nvd(record)
    if _is_osv_record(record):
        return _normalise_osv(record)
    if record.get("descriptions"):
        return _normalise_nvd(record)
    if record.get("id"):
        return _normalise_osv(record)
    return None


def _records_in_payload(payload: Any) -> list[Any]:
    """Accept a single record, a bare array, or a wrapper object full of records."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in (
            "vulns",
            "vulnerabilities",
            "CVE_Items",
            "cve_items",
            "advisories",
            "records",
        ):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        return [payload]
    return []


# --- persistence -----------------------------------------------------------------------


def _persist(session: Session, normalised: dict[str, Any]) -> None:
    """Upsert one advisory and replace its affected-package rows."""
    score = normalised.get("cvss_score")
    advisory = session.scalars(
        select(Advisory).where(Advisory.osv_id == normalised["osv_id"])
    ).first()
    if advisory is None:
        advisory = Advisory(osv_id=normalised["osv_id"])
        session.add(advisory)

    advisory.summary = normalised.get("summary") or ""
    advisory.details = normalised.get("details") or ""
    advisory.aliases = list(normalised.get("aliases") or [])
    advisory.cvss_score = score
    advisory.cvss_vector = normalised.get("cvss_vector")
    advisory.severity_label = severity_from_score(score)
    advisory.raw = normalised.get("raw") or {}
    session.flush()

    session.execute(delete(AdvisoryPackage).where(AdvisoryPackage.advisory_id == advisory.id))
    for package in normalised.get("packages") or []:
        session.add(
            AdvisoryPackage(
                advisory_id=advisory.id,
                ecosystem=str(package.get("ecosystem") or "unknown")[:64],
                norm_name=str(package.get("norm_name"))[:512],
                ranges=list(package.get("ranges") or []),
                versions=list(package.get("versions") or []),
            )
        )
    session.flush()


def _archive_entries(archive: zipfile.ZipFile) -> Iterable[zipfile.ZipInfo]:
    return sorted(archive.infolist(), key=lambda info: info.filename)


#: Wrapper array keys tried, in order, when streaming a large JSON entry; a bare top-level
#: array (OSV dumps) is handled by the final ``item`` fallback.
_STREAM_ARRAY_KEYS = (
    "cve_items",
    "vulnerabilities",
    "vulns",
    "CVE_Items",
    "records",
    "advisories",
)


class _StreamLimitExceeded(Exception):
    """A streamed entry tripped a zip-bomb guard (byte or record ceiling)."""


class _StreamProgress:
    """Running tally of real bytes read and records produced for one streamed entry."""

    __slots__ = ("bytes_read", "records")

    def __init__(self) -> None:
        self.bytes_read = 0
        self.records = 0


class _CountingReader:
    """File-like wrapper that tallies the real (uncompressed) bytes ijson pulls from it.

    Counting what is actually read means the zip-bomb guards never trust attacker-declared
    sizes; the running total reflects bytes the decompressor really produced.
    """

    def __init__(self, stream: Any, progress: _StreamProgress) -> None:
        self._stream = stream
        self._progress = progress

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(size)
        self._progress.bytes_read += len(chunk)
        return chunk


def _stream_entry_records(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    bytes_budget: int,
    progress: _StreamProgress,
) -> Iterator[Any]:
    """Yield objects from a large JSON-array entry without loading it whole into memory.

    The known wrapper array keys are tried in order, then a bare top-level array. *bytes_budget*
    is the remaining cumulative uncompressed allowance for the archive; if the bytes actually
    read for this entry exceed it, or the per-entry record ceiling is hit, a
    :class:`_StreamLimitExceeded` is raised so the caller can report it consistently.
    *progress* carries the running byte/record counts back to the caller even if streaming
    stops early.
    """
    last_error: Optional[Exception] = None
    for key in _STREAM_ARRAY_KEYS + (None,):
        prefix = f"{key}.item" if key is not None else "item"
        with archive.open(info, "r") as raw:
            reader = _CountingReader(raw, progress)
            produced_here = 0
            try:
                # ``use_float`` keeps numbers as plain floats (not Decimal), matching
                # ``json.loads`` so the record stored in the JSON ``raw`` column stays
                # serialisable.
                for obj in ijson.items(reader, prefix, use_float=True):
                    if progress.bytes_read > bytes_budget:
                        raise _StreamLimitExceeded(
                            "cumulative uncompressed bytes exceeded the "
                            f"{MAX_TOTAL_UNCOMPRESSED_BYTES}-byte archive limit"
                        )
                    progress.records += 1
                    produced_here += 1
                    if progress.records > MAX_ENTRY_RECORDS:
                        raise _StreamLimitExceeded(
                            f"record count exceeded the {MAX_ENTRY_RECORDS}-record "
                            "per-entry ceiling"
                        )
                    yield obj
            except _StreamLimitExceeded:
                raise
            except ijson.JSONError as exc:
                last_error = exc
                if produced_here:
                    # Partial parse under a matching key: do not retry other prefixes.
                    raise
                # Wrong key for this shape: reset the byte tally and try the next prefix.
                progress.bytes_read = 0
                continue
            if produced_here:
                return
            progress.bytes_read = 0
    if last_error is not None:
        raise last_error


def import_archive(session: Session, zip_path: Any) -> CatalogImportResult:
    """Import an offline OSV/NVD ZIP archive from ``DATASETS_DIR``.

    *zip_path* is a filename (or a path relative to ``DATASETS_DIR``). Raises
    :class:`UnsafeArchivePath` or :class:`ArchiveNotFound` before any work is done; every
    other failure mode is reported through the returned :class:`CatalogImportResult` and the
    ``catalog_imports`` row it mirrors.
    """
    path = resolve_archive_path(zip_path)
    source = path.name
    sha256 = _sha256_of_file(path)

    imported = 0
    skipped = 0
    failed = 0
    warnings: list[str] = []

    def warn(message: str) -> None:
        if len(warnings) < MAX_WARNINGS:
            warnings.append(message)
        elif len(warnings) == MAX_WARNINGS:
            warnings.append("additional warnings were suppressed")

    fatal: Optional[str] = None
    try:
        with zipfile.ZipFile(path) as archive:
            total_uncompressed = sum(max(info.file_size, 0) for info in archive.infolist())
            total_compressed = sum(max(info.compress_size, 0) for info in archive.infolist())
            if (
                total_compressed > 0
                and total_uncompressed > RATIO_FLOOR_BYTES
                and total_uncompressed / total_compressed > MAX_COMPRESSION_RATIO
            ):
                fatal = (
                    "archive refused: compression ratio "
                    f"{total_uncompressed / total_compressed:.0f}:1 exceeds the "
                    f"{MAX_COMPRESSION_RATIO}:1 limit"
                )
            else:
                pending = 0
                total_streamed = 0

                def _process_records(name: str, records: Iterable[Any]) -> None:
                    """Persist each record with per-record isolation and batched commits."""
                    nonlocal imported, skipped, failed, pending
                    for index, record in enumerate(records):
                        normalised = normalise_record(record)
                        if normalised is None:
                            skipped += 1
                            warn(
                                f"entry '{name}' record {index} skipped: unrecognised "
                                "advisory shape"
                            )
                            continue
                        try:
                            with session.begin_nested():
                                _persist(session, normalised)
                        except Exception as exc:  # noqa: BLE001 - isolate one bad record
                            failed += 1
                            warn(
                                f"entry '{name}' record "
                                f"'{normalised.get('osv_id')}' failed: "
                                f"{type(exc).__name__}: {exc}"
                            )
                            continue
                        imported += 1
                        pending += 1
                        if pending >= COMMIT_BATCH_SIZE:
                            session.commit()
                            pending = 0

                for info in _archive_entries(archive):
                    name = info.filename
                    if name.endswith("/") or info.is_dir():
                        continue
                    if not _entry_is_safe(name):
                        skipped += 1
                        warn(f"entry '{name}' refused: unsafe path outside the archive root")
                        continue
                    if not name.lower().endswith(".json"):
                        skipped += 1
                        warn(f"entry '{name}' skipped: not a .json record")
                        continue

                    if info.file_size > MAX_ENTRY_BYTES:
                        # Large array entry (e.g. an NVD yearly feed): stream it rather than
                        # reading it whole, enforcing the cumulative byte and record ceilings
                        # against bytes actually decompressed.
                        bytes_budget = MAX_TOTAL_UNCOMPRESSED_BYTES - total_streamed
                        if bytes_budget <= 0:
                            skipped += 1
                            warn(
                                f"entry '{name}' skipped: archive exceeded the "
                                f"{MAX_TOTAL_UNCOMPRESSED_BYTES}-byte cumulative limit"
                            )
                            continue
                        progress = _StreamProgress()
                        try:
                            _process_records(
                                name,
                                _stream_entry_records(
                                    archive, info, bytes_budget, progress
                                ),
                            )
                        except _StreamLimitExceeded as exc:
                            skipped += 1
                            warn(f"entry '{name}' truncated: {exc}")
                        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                            failed += 1
                            warn(
                                f"entry '{name}' could not be read: "
                                f"{type(exc).__name__}: {exc}"
                            )
                        except ijson.JSONError as exc:
                            failed += 1
                            warn(f"entry '{name}' is not valid JSON: {exc}")
                        total_streamed += progress.bytes_read
                        if progress.records == 0:
                            skipped += 1
                            warn(f"entry '{name}' skipped: no advisory records found")
                        continue

                    try:
                        with archive.open(info, "r") as handle:
                            payload_bytes = handle.read(MAX_ENTRY_BYTES + 1)
                    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                        failed += 1
                        warn(f"entry '{name}' could not be read: {type(exc).__name__}: {exc}")
                        continue
                    if len(payload_bytes) > MAX_ENTRY_BYTES:
                        skipped += 1
                        warn(
                            f"entry '{name}' skipped: expands beyond the "
                            f"{MAX_ENTRY_BYTES}-byte per-entry limit"
                        )
                        continue
                    total_streamed += len(payload_bytes)
                    try:
                        payload = json.loads(payload_bytes.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        failed += 1
                        warn(f"entry '{name}' is not valid JSON: {exc}")
                        continue

                    records = _records_in_payload(payload)
                    if not records:
                        skipped += 1
                        warn(f"entry '{name}' skipped: no advisory records found")
                        continue

                    _process_records(name, records)
                if pending:
                    session.commit()
    except zipfile.BadZipFile as exc:
        fatal = f"archive refused: not a readable ZIP file ({exc})"
    except OSError as exc:
        fatal = f"archive could not be read: {type(exc).__name__}: {exc}"

    if fatal:
        session.rollback()
        warn(fatal)

    if fatal or imported == 0:
        status = "failed"
    elif failed or skipped:
        status = "partial"
    else:
        status = "ok"

    record_row = CatalogImport(
        source=source,
        sha256=sha256,
        status=status,
        records_imported=imported,
        records_skipped=skipped,
        records_failed=failed,
    )
    session.add(record_row)
    session.commit()

    return CatalogImportResult(
        source=source,
        sha256=sha256,
        status=status,
        records_imported=imported,
        records_skipped=skipped,
        records_failed=failed,
        warnings=warnings,
        id=record_row.id,
        created_at=record_row.created_at,
    )
