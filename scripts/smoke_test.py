"""AirSCA verification harness - the project's test command.

Run every section:

    $env:PYTHONPATH="<project root>"; python scripts\\smoke_test.py

Or a subset:

    python scripts\\smoke_test.py --only parser,matcher,dedupe,security

Sections
--------
``parser``    manifest classification (PINNED / UNRESOLVED / SKIPPED / INVALID).
``matcher``   OSV interval boundaries, explicit version lists, unparseable bounds.
``dedupe``    Union-Find alias collapsing and canonical key preference.
``importer``  offline ZIP import, CVSS scoring, idempotent upsert, zip-slip refusal.
``ollama``    enrichment degradation to the labelled deterministic fallback.
``graph``     radial payload shape, ring assignment and byte-identical repeatability.
``security``  bcrypt round trips, over-long passwords, expired tokens, role ranks.
``api``       live HTTP checks against 127.0.0.1:8000 (skipped when the port is closed).

Every section creates only rows it owns (``SMOKE-TEST-*`` advisories and its own scan) and
removes them again, so the harness is safe to run against the working database. The
``importer`` section needs the fixture archive ``datasets/smoke-osv.zip``; the command that
builds it is printed if it is missing.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import socket
import sys
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Callable, Optional

# Allow `python scripts\smoke_test.py` to work whether or not PYTHONPATH is set.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import jwt  # noqa: E402
from sqlalchemy import delete, func, select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from core.config import get_settings  # noqa: E402
from core.offline_guard import install_offline_guard  # noqa: E402
from core.security import (  # noqa: E402
    create_access_token,
    decode_token,
    hash_password,
    role_rank,
    verify_password,
)
from db.models import (  # noqa: E402
    Advisory,
    AdvisoryPackage,
    CatalogImport,
    Entity,
    Evidence,
    Finding,
    Link,
    Scan,
    severity_from_score,
)
from db.session import SessionLocal, check_database  # noqa: E402
from services.dedupe import group_advisories  # noqa: E402
from services.graph_builder import ScanNotFound, build_graph  # noqa: E402
from services.importer import (  # noqa: E402
    ArchiveNotFound,
    UnsafeArchivePath,
    cvss_base_score,
    import_archive,
)
from services.matcher import match_packages  # noqa: E402
from services.ollama import classify_offline, extract_threat_vector, ping  # noqa: E402
from services.parser import (  # noqa: E402
    STATUS_INVALID,
    STATUS_PINNED,
    STATUS_SKIPPED,
    STATUS_UNRESOLVED,
    canonical_name,
    parse_requirements,
)

SECTIONS = (
    "parser",
    "matcher",
    "dedupe",
    "importer",
    "ollama",
    "graph",
    "security",
    "api",
)

SMOKE_ADVISORY_PREFIX = "SMOKE-TEST-"
SMOKE_FIXTURE_ARCHIVE = "smoke-osv.zip"
SMOKE_EVIL_ARCHIVE = "smoke-evil.zip"
SMOKE_FIXTURE_OSV_ID = "GHSA-smoke-0001"
API_BASE_URL = "http://127.0.0.1:8000"

FIXTURE_BUILD_COMMAND = (
    'python -c "import json,zipfile; rec={\'id\':\'GHSA-smoke-0001\',\'aliases\':'
    "['CVE-2099-0001'],'summary':'smoke','details':'d','severity':[{'type':'CVSS_V3',"
    "'score':'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}],'affected':[{'package':"
    "{'ecosystem':'PyPI','name':'Flask'},'ranges':[{'type':'ECOSYSTEM','events':"
    "[{'introduced':'2.0.0'},{'fixed':'2.0.3'}]}]}]}; "
    "zipfile.ZipFile('datasets/smoke-osv.zip','w').writestr("
    "'a/GHSA-smoke-0001.json', json.dumps(rec))\""
)


class SectionSkipped(Exception):
    """Raised by a section that cannot run in this environment."""


def _require_database() -> None:
    probe = check_database()
    if not probe["ok"]:
        raise AssertionError(
            f"PostgreSQL is not reachable at {probe['url']}: {probe['error']}"
        )


def _delete_smoke_advisories(session: Session) -> None:
    session.execute(
        delete(Advisory).where(Advisory.osv_id.like(f"{SMOKE_ADVISORY_PREFIX}%"))
    )
    session.commit()


# --- parser ----------------------------------------------------------------------------

_PARSER_MANIFEST_LINES = (
    "flask==2.0.1",
    "django>=3.2",
    "requests==2.*",
    "-r other.txt",
    "-e .",
    "git+https://x#egg=y",
    "!!!bad==",
    'urllib3==1.26.4 ; python_version<"3.12"  # trailing comment',
)

_PARSER_EXPECTED = (
    STATUS_PINNED,
    STATUS_UNRESOLVED,
    STATUS_UNRESOLVED,
    STATUS_SKIPPED,
    STATUS_SKIPPED,
    STATUS_SKIPPED,
    STATUS_INVALID,
    STATUS_PINNED,
)


def section_parser() -> list[str]:
    manifest = "\n".join(_PARSER_MANIFEST_LINES) + "\n"
    result = parse_requirements(manifest, filename="requirements.txt")

    assert len(result.packages) == len(_PARSER_MANIFEST_LINES), (
        f"expected {len(_PARSER_MANIFEST_LINES)} parsed lines, "
        f"got {len(result.packages)}"
    )
    for index, (package, expected) in enumerate(zip(result.packages, _PARSER_EXPECTED)):
        assert package.status == expected, (
            f"line {index + 1} {_PARSER_MANIFEST_LINES[index]!r}: expected {expected}, "
            f"got {package.status} ({package.reason})"
        )
        assert package.line_no == index + 1, (
            f"line number drift on {_PARSER_MANIFEST_LINES[index]!r}: got {package.line_no}"
        )
        assert package.reason, f"line {index + 1} has no human-readable reason"

    assert result.counts == {
        "total": 8,
        "pinned": 2,
        "unresolved": 2,
        "skipped": 3,
        "invalid": 1,
    }, f"unexpected counts: {result.counts}"

    flask = result.packages[0]
    assert flask.version == "2.0.1" and flask.norm_name == "flask", (
        f"flask pin not captured: version={flask.version} norm_name={flask.norm_name}"
    )
    urllib3 = result.packages[7]
    assert urllib3.version == "1.26.4", f"markers broke the pin: {urllib3.version}"
    assert urllib3.markers and "python_version" in urllib3.markers, (
        f"environment marker not recorded: {urllib3.markers}"
    )
    assert "#" not in (urllib3.markers or ""), (
        f"the trailing comment leaked into the markers: {urllib3.markers!r}"
    )
    assert "#" in urllib3.raw_line, "raw_line must preserve the line as written"
    assert "#egg=y" in result.packages[5].raw_line, (
        "a URL fragment was mistaken for a comment"
    )

    assert canonical_name("Flask_Login") == "flask-login"
    assert canonical_name("Zope.Interface") == "zope-interface"
    assert canonical_name("  SomePkg  ") == "somepkg"

    blanks = parse_requirements("\n# only a comment\n\nflask==2.0.1\n")
    assert blanks.counts == {
        "total": 4,
        "pinned": 1,
        "unresolved": 0,
        "skipped": 3,
        "invalid": 0,
    }, f"blank/comment handling changed: {blanks.counts}"

    continued = parse_requirements("flask==2.0.1 \\\n    ; python_version>\"3.8\"\n")
    assert len(continued.packages) == 1, "backslash continuation was not joined"
    assert continued.packages[0].status == STATUS_PINNED

    wildcard = result.packages[2]
    assert "wildcard" in wildcard.reason, f"wildcard reason missing: {wildcard.reason}"
    assert result.warnings, "parser produced no warnings for an unresolved manifest"
    assert any("UNRESOLVED" in warning for warning in result.warnings), (
        f"no unresolved warning: {result.warnings}"
    )

    return [
        f"8 manifest lines classified {'/'.join(_PARSER_EXPECTED)}",
        f"counts {result.counts}",
        f"{len(result.warnings)} warning(s) emitted",
    ]


# --- matcher ---------------------------------------------------------------------------

_MATCHER_PACKAGE = "smoke-matcher-pkg"
_MATCHER_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _seed_matcher_advisories(session: Session) -> None:
    definitions = (
        (
            f"{SMOKE_ADVISORY_PREFIX}GHSA-0001",
            9.8,
            "CRITICAL",
            [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.3"}]}],
            [],
        ),
        (
            f"{SMOKE_ADVISORY_PREFIX}GHSA-0002",
            5.3,
            "MEDIUM",
            [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            [],
        ),
        (
            f"{SMOKE_ADVISORY_PREFIX}GHSA-0003",
            7.5,
            "HIGH",
            [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "banana"}, {"fixed": "2.0.3"}],
                }
            ],
            [],
        ),
        (
            f"{SMOKE_ADVISORY_PREFIX}GHSA-0004",
            4.0,
            "MEDIUM",
            [],
            ["2.0.1"],
        ),
    )
    for osv_id, score, label, ranges, versions in definitions:
        advisory = Advisory(
            osv_id=osv_id,
            summary=f"{osv_id} smoke advisory",
            details="Created by scripts/smoke_test.py and removed again.",
            aliases=[],
            cvss_score=score,
            cvss_vector=_MATCHER_VECTOR,
            severity_label=label,
            raw={},
        )
        session.add(advisory)
        session.flush()
        session.add(
            AdvisoryPackage(
                advisory_id=advisory.id,
                ecosystem="PyPI",
                norm_name=_MATCHER_PACKAGE,
                ranges=ranges,
                versions=versions,
            )
        )
    session.commit()


def section_matcher() -> list[str]:
    _require_database()
    session = SessionLocal()
    try:
        _delete_smoke_advisories(session)
        _seed_matcher_advisories(session)

        def matched_ids(manifest: str) -> tuple[set[str], list[str]]:
            parsed = parse_requirements(manifest)
            matches, warnings = match_packages(session, parsed.packages)
            results = matches.get(_MATCHER_PACKAGE, [])
            return {item.osv_id for item in results}, warnings

        at_lower_bound, _ = matched_ids(f"{_MATCHER_PACKAGE}==2.0.0\n")
        assert f"{SMOKE_ADVISORY_PREFIX}GHSA-0001" in at_lower_bound, (
            f"2.0.0 must be affected by an interval introduced at 2.0.0: {at_lower_bound}"
        )

        inside, warnings = matched_ids(f"{_MATCHER_PACKAGE}==2.0.1\n")
        assert f"{SMOKE_ADVISORY_PREFIX}GHSA-0001" in inside, f"2.0.1 not matched: {inside}"
        assert f"{SMOKE_ADVISORY_PREFIX}GHSA-0002" in inside, (
            f"introduced '0' must affect every version: {inside}"
        )
        assert f"{SMOKE_ADVISORY_PREFIX}GHSA-0004" in inside, (
            f"explicit version list not honoured: {inside}"
        )
        assert f"{SMOKE_ADVISORY_PREFIX}GHSA-0003" not in inside, (
            f"an interval with an unparseable bound must be skipped: {inside}"
        )
        assert any("banana" in warning for warning in warnings), (
            f"no warning for the unparseable bound: {warnings}"
        )

        at_fixed, _ = matched_ids(f"{_MATCHER_PACKAGE}==2.0.3\n")
        assert f"{SMOKE_ADVISORY_PREFIX}GHSA-0001" not in at_fixed, (
            f"the fixed bound is exclusive, 2.0.3 must not match: {at_fixed}"
        )
        assert f"{SMOKE_ADVISORY_PREFIX}GHSA-0002" in at_fixed, (
            "the unbounded advisory must still match 2.0.3"
        )

        unresolved_parsed = parse_requirements(f"{_MATCHER_PACKAGE}>=2.0\n")
        unresolved_matches, _ = match_packages(session, unresolved_parsed.packages)
        assert unresolved_matches == {}, (
            f"UNRESOLVED packages must never be matched: {unresolved_matches}"
        )

        detail_parsed = parse_requirements(f"{_MATCHER_PACKAGE}==2.0.1\n")
        detail_matches, _ = match_packages(session, detail_parsed.packages)
        ordered = detail_matches[_MATCHER_PACKAGE]
        assert ordered[0].osv_id == f"{SMOKE_ADVISORY_PREFIX}GHSA-0001", (
            f"results must be ordered most severe first: {[m.osv_id for m in ordered]}"
        )
        primary = ordered[0]
        assert primary.explanation == (
            f"{_MATCHER_PACKAGE} 2.0.1 is affected: >= 2.0.0, < 2.0.3 (fixed in 2.0.3)"
        ), f"unexpected explanation: {primary.explanation!r}"
        assert primary.fixed_versions == ["2.0.3"], (
            f"fixed_versions wrong: {primary.fixed_versions}"
        )
        assert primary.matched_version == "2.0.1"
        assert primary.severity_label == "CRITICAL"
        explicit = next(
            item for item in ordered if item.osv_id == f"{SMOKE_ADVISORY_PREFIX}GHSA-0004"
        )
        assert "listed as affected" in explicit.explanation, (
            f"explicit version explanation wrong: {explicit.explanation!r}"
        )

        invalid_pin = parse_requirements(f"{_MATCHER_PACKAGE}==2.0.1\n")
        invalid_pin.packages[0].version = "not-a-version"
        _, invalid_warnings = match_packages(session, invalid_pin.packages)
        assert any("not a valid PEP 440" in warning for warning in invalid_warnings), (
            f"an unparseable pin must warn, not raise: {invalid_warnings}"
        )

        return [
            "boundaries: 2.0.0 affected, 2.0.1 affected, 2.0.3 not affected",
            "introduced '0' matches every version; explicit version list honoured",
            f"{len(warnings)} degradation warning(s), none raised",
        ]
    finally:
        _delete_smoke_advisories(session)
        session.close()


# --- dedupe ----------------------------------------------------------------------------


def section_dedupe() -> list[str]:
    ghsa_uuid = uuid.uuid4()
    pysec_uuid = uuid.uuid4()
    unrelated_uuid = uuid.uuid4()
    records = [
        {
            "advisory_id": ghsa_uuid,
            "osv_id": "GHSA-x",
            "aliases": ["CVE-1"],
            "cvss_score": 9.8,
            "cvss_vector": _MATCHER_VECTOR,
            "summary": "ghsa summary",
        },
        {
            "advisory_id": pysec_uuid,
            "osv_id": "PYSEC-y",
            "aliases": ["GHSA-x"],
            "cvss_score": 5.0,
            "cvss_vector": None,
            "summary": "pysec summary",
        },
        {
            "advisory_id": unrelated_uuid,
            "osv_id": "GHSA-z",
            "aliases": [],
            "cvss_score": None,
            "cvss_vector": None,
            "summary": "",
        },
    ]

    groups = group_advisories(records)
    assert len(groups) == 2, f"expected 2 groups, got {[g.canonical_key for g in groups]}"

    collapsed = next(group for group in groups if "PYSEC-y" in group.source_ids)
    assert collapsed.canonical_key == "CVE-1", (
        f"canonical key preference broken: {collapsed.canonical_key}"
    )
    assert collapsed.source_ids == ["CVE-1", "GHSA-x", "PYSEC-y"], (
        f"source provenance lost: {collapsed.source_ids}"
    )
    assert collapsed.aliases == ["GHSA-x", "PYSEC-y"], (
        f"aliases must exclude the canonical key: {collapsed.aliases}"
    )
    assert collapsed.cvss_score == 9.8, f"group score must be the max: {collapsed.cvss_score}"
    assert collapsed.severity_label == "CRITICAL", (
        f"severity must come from the group score: {collapsed.severity_label}"
    )
    assert collapsed.summary == "ghsa summary", f"representative summary: {collapsed.summary!r}"
    assert collapsed.advisory_ids == [ghsa_uuid, pysec_uuid], (
        f"advisory ids wrong or unordered: {collapsed.advisory_ids}"
    )

    lonely = next(group for group in groups if group.canonical_key == "GHSA-z")
    assert lonely.cvss_score is None and lonely.severity_label == "UNKNOWN", (
        f"a scoreless advisory must stay UNKNOWN: {lonely}"
    )

    repeat = group_advisories(records)
    assert [group.to_dict() for group in repeat] == [
        group.to_dict() for group in groups
    ], "grouping is not deterministic"

    assert severity_from_score(9.0) == "CRITICAL"
    assert severity_from_score(7.0) == "HIGH"
    assert severity_from_score(4.0) == "MEDIUM"
    assert severity_from_score(0.1) == "LOW"
    assert severity_from_score(0) == "NONE"
    assert severity_from_score(None) == "UNKNOWN"

    return [
        "GHSA-x + PYSEC-y collapsed to CVE-1 with 3 source ids",
        "unrelated advisory kept separate; severity bands verified",
    ]


# --- importer --------------------------------------------------------------------------


def _write_evil_archive(path: Path) -> None:
    """Build a path-traversal probe archive (no advisory data, removed afterwards)."""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("../evil.json", "{}")
        archive.writestr("/abs/evil.json", "{}")
        archive.writestr("nested/../../evil.json", "{}")


def section_importer() -> list[str]:
    _require_database()
    settings = get_settings()
    datasets_dir = Path(settings.DATASETS_DIR)
    fixture = datasets_dir / SMOKE_FIXTURE_ARCHIVE
    if not fixture.is_file():
        raise AssertionError(
            f"fixture archive {fixture} is missing. Build it from the project root with:\n"
            f"    {FIXTURE_BUILD_COMMAND}"
        )

    score, vector = cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8, f"CVSS v3.1 base score wrong: {score}"
    assert vector and vector.startswith("CVSS:3.1"), f"vector not preserved: {vector}"
    assert cvss_base_score("AV:N/AC:L/Au:N/C:P/I:P/A:P")[0] == 7.5, "CVSS v2 scoring broken"
    assert cvss_base_score("not-a-vector")[0] is None, "a bad vector must score None"

    session = SessionLocal()
    evil_archive = datasets_dir / SMOKE_EVIL_ARCHIVE
    escaped_target = datasets_dir.parent / "evil.json"
    try:
        session.execute(delete(Advisory).where(Advisory.osv_id == SMOKE_FIXTURE_OSV_ID))
        session.commit()

        first = import_archive(session, SMOKE_FIXTURE_ARCHIVE)
        assert first.records_imported == 1, f"expected 1 imported record: {first.to_dict()}"
        assert first.records_failed == 0, f"no record may fail: {first.to_dict()}"
        assert first.status == "ok", f"status should be ok: {first.to_dict()}"
        assert len(first.sha256) == 64, f"archive sha256 missing: {first.sha256}"

        advisory = session.scalars(
            select(Advisory).where(Advisory.osv_id == SMOKE_FIXTURE_OSV_ID)
        ).one()
        assert advisory.cvss_score == 9.8, f"cvss_score wrong: {advisory.cvss_score}"
        assert advisory.severity_label == "CRITICAL", (
            f"severity label wrong: {advisory.severity_label}"
        )
        assert advisory.aliases == ["CVE-2099-0001"], f"aliases wrong: {advisory.aliases}"
        packages = session.scalars(
            select(AdvisoryPackage).where(AdvisoryPackage.advisory_id == advisory.id)
        ).all()
        assert len(packages) == 1, f"expected 1 advisory package row: {len(packages)}"
        assert packages[0].norm_name == "flask", (
            f"package name not canonicalised: {packages[0].norm_name}"
        )
        assert packages[0].ecosystem == "PyPI"

        imports_before = session.scalar(
            select(func.count())
            .select_from(CatalogImport)
            .where(CatalogImport.source == SMOKE_FIXTURE_ARCHIVE)
        )
        second = import_archive(session, SMOKE_FIXTURE_ARCHIVE)
        assert second.records_imported == 1, f"re-import must re-upsert: {second.to_dict()}"
        advisory_rows = session.scalar(
            select(func.count())
            .select_from(Advisory)
            .where(Advisory.osv_id == SMOKE_FIXTURE_OSV_ID)
        )
        assert advisory_rows == 1, f"upsert is not idempotent: {advisory_rows} rows"
        package_rows = session.scalar(
            select(func.count())
            .select_from(AdvisoryPackage)
            .where(AdvisoryPackage.advisory_id == advisory.id)
        )
        assert package_rows == 1, f"advisory packages were duplicated: {package_rows} rows"
        imports_after = session.scalar(
            select(func.count())
            .select_from(CatalogImport)
            .where(CatalogImport.source == SMOKE_FIXTURE_ARCHIVE)
        )
        assert imports_after == (imports_before or 0) + 1, (
            "each import must write exactly one catalog_imports row"
        )

        _write_evil_archive(evil_archive)
        evil = import_archive(session, SMOKE_EVIL_ARCHIVE)
        assert evil.records_imported == 0, f"an unsafe archive must import nothing: {evil}"
        assert evil.records_skipped >= 3, (
            f"every unsafe entry must be recorded as skipped: {evil.to_dict()}"
        )
        assert evil.status in ("failed", "partial"), f"unexpected status: {evil.status}"
        assert any("refused" in warning for warning in evil.warnings), (
            f"the refusal was not recorded: {evil.warnings}"
        )
        assert not escaped_target.exists(), (
            f"zip-slip wrote outside the datasets directory: {escaped_target}"
        )

        for unsafe in ("../evil.zip", "..\\evil.zip", "/etc/passwd", ""):
            try:
                import_archive(session, unsafe)
            except UnsafeArchivePath:
                continue
            except ArchiveNotFound as exc:  # pragma: no cover - defensive
                raise AssertionError(
                    f"{unsafe!r} should be refused as unsafe, not merely missing: {exc}"
                ) from None
            raise AssertionError(f"{unsafe!r} was not refused")

        try:
            import_archive(session, "definitely-not-here.zip")
        except ArchiveNotFound:
            pass
        else:
            raise AssertionError("a missing archive must raise ArchiveNotFound")

        return [
            f"{SMOKE_FIXTURE_ARCHIVE}: 1 imported, 0 failed, cvss 9.8 CRITICAL, norm_name 'flask'",
            "re-import left one advisory row and wrote a second catalog_imports row",
            f"path traversal refused: {len(evil.warnings)} warning(s), nothing written outside "
            f"{datasets_dir.name}",
        ]
    finally:
        if evil_archive.exists():
            evil_archive.unlink()
        session.execute(delete(CatalogImport).where(CatalogImport.source == SMOKE_EVIL_ARCHIVE))
        session.commit()
        session.close()


# --- ollama ----------------------------------------------------------------------------


def section_ollama() -> list[str]:
    original = os.environ.get("OLLAMA_URL")
    os.environ["OLLAMA_URL"] = "http://127.0.0.1:1"
    get_settings.cache_clear()
    try:
        envelope = asyncio.run(
            extract_threat_vector(
                "Remote code execution in the template renderer",
                "A crafted template triggers arbitrary code execution on the server.",
                _MATCHER_VECTOR,
                f"{SMOKE_ADVISORY_PREFIX}CVE-0001",
            )
        )
        assert envelope["status"] == "unavailable", f"status wrong: {envelope['status']}"
        assert envelope["source"] == "fallback", f"source wrong: {envelope['source']}"
        assert envelope["cached"] is False
        assert isinstance(envelope["latency_ms"], int)
        assert set(envelope) == {
            "status",
            "source",
            "model",
            "latency_ms",
            "cached",
            "result",
        }, f"envelope keys drifted: {sorted(envelope)}"
        result = envelope["result"]
        assert set(result) == {
            "threat_vector",
            "exploit_prerequisites",
            "mitigations",
            "attacker_capability",
            "confidence",
        }, f"result keys drifted: {sorted(result)}"
        assert result["threat_vector"].strip(), "the fallback produced no threat vector"
        assert "code execution" in result["threat_vector"].lower(), (
            f"the RCE rule did not fire: {result['threat_vector']}"
        )
        assert result["exploit_prerequisites"], "no exploit prerequisites"
        assert any("AV:N" in item for item in result["exploit_prerequisites"]), (
            f"CVSS vector metrics were not used: {result['exploit_prerequisites']}"
        )
        assert result["mitigations"], "no mitigations"
        assert result["attacker_capability"] == "unauthenticated remote attacker", (
            f"capability derived wrongly: {result['attacker_capability']}"
        )
        assert 0.0 <= result["confidence"] <= 1.0

        probe = asyncio.run(ping())
        assert probe["reachable"] is False, "a closed port must not report reachable"
        assert probe["error"], "an unreachable Ollama must report an error string"
        assert probe["model_present"] is False
        assert set(probe) == {"reachable", "models", "model_present", "error"}

        sqli = classify_offline("SQL injection in the query builder", "", None)
        assert "SQL injection" in sqli["threat_vector"], f"rule mismatch: {sqli}"
        traversal = classify_offline("Path traversal when extracting archives", "", None)
        assert "Path traversal" in traversal["threat_vector"], f"rule mismatch: {traversal}"
        unknown = classify_offline("An unspecified issue", "", None)
        assert "Unclassified" in unknown["threat_vector"], f"generic rule missing: {unknown}"
        assert classify_offline("x", "y", None) == classify_offline("x", "y", None), (
            "the offline classifier is not deterministic"
        )

        return [
            "closed Ollama port degraded to status=unavailable source=fallback",
            "keyword rules fired for RCE, SQL injection and path traversal",
            "ping() reported unreachable without raising",
        ]
    finally:
        if original is None:
            os.environ.pop("OLLAMA_URL", None)
        else:
            os.environ["OLLAMA_URL"] = original
        get_settings.cache_clear()


# --- graph -----------------------------------------------------------------------------


def _build_graph_fixture(session: Session) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """Create a scan with one project, two packages and one vulnerability."""
    content = f"smoke-graph-pkg==1.0.0\nsmoke-graph-other>=2.0\n# {uuid.uuid4()}\n"
    evidence = Evidence(
        filename="smoke-graph-requirements.txt",
        sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        content=content,
        size_bytes=len(content.encode("utf-8")),
    )
    session.add(evidence)
    session.flush()

    scan = Scan(
        evidence_id=evidence.id,
        status="completed",
        stats={"total": 2, "pinned": 1, "unresolved": 1},
        warnings=[],
    )
    session.add(scan)
    session.flush()

    advisory = Advisory(
        osv_id=f"{SMOKE_ADVISORY_PREFIX}CVE-GRAPH",
        summary="graph fixture advisory",
        details="Created by scripts/smoke_test.py and removed again.",
        aliases=[f"{SMOKE_ADVISORY_PREFIX}GHSA-GRAPH"],
        cvss_score=9.8,
        cvss_vector=_MATCHER_VECTOR,
        severity_label="CRITICAL",
        raw={},
    )
    session.add(advisory)
    session.flush()

    project = Entity(
        scan_id=scan.id,
        type="PROJECT",
        key="project:smoke-graph-requirements.txt",
        name="smoke-graph-requirements.txt",
        version=None,
        attrs={"source_ids": []},
    )
    pinned = Entity(
        scan_id=scan.id,
        type="PACKAGE",
        key="pkg:smoke-graph-pkg@1.0.0",
        name="smoke-graph-pkg",
        version="1.0.0",
        attrs={"status": "PINNED", "reason": "exact pin ==1.0.0"},
    )
    unresolved = Entity(
        scan_id=scan.id,
        type="PACKAGE",
        key="pkg:smoke-graph-other@unresolved",
        name="smoke-graph-other",
        version=None,
        attrs={"status": "UNRESOLVED", "reason": "version range '>=2.0' is not an exact pin"},
    )
    vulnerability = Entity(
        scan_id=scan.id,
        type="VULNERABILITY",
        key=f"{SMOKE_ADVISORY_PREFIX}CVE-GRAPH",
        name=f"{SMOKE_ADVISORY_PREFIX}CVE-GRAPH",
        version=None,
        attrs={
            "source_ids": [
                f"{SMOKE_ADVISORY_PREFIX}CVE-GRAPH",
                f"{SMOKE_ADVISORY_PREFIX}GHSA-GRAPH",
            ],
            "aliases": [f"{SMOKE_ADVISORY_PREFIX}GHSA-GRAPH"],
            "cvss_score": 9.8,
            "cvss_vector": _MATCHER_VECTOR,
            "severity_label": "CRITICAL",
        },
    )
    session.add_all([project, pinned, unresolved, vulnerability])
    session.flush()

    session.add_all(
        [
            Link(
                scan_id=scan.id,
                source_id=project.id,
                target_id=pinned.id,
                type="CONTAINS",
                attrs={},
            ),
            Link(
                scan_id=scan.id,
                source_id=project.id,
                target_id=unresolved.id,
                type="CONTAINS",
                attrs={},
            ),
            Link(
                scan_id=scan.id,
                source_id=pinned.id,
                target_id=vulnerability.id,
                type="AFFECTED_BY",
                attrs={},
            ),
        ]
    )
    session.add(
        Finding(
            scan_id=scan.id,
            package_entity_id=pinned.id,
            vulnerability_entity_id=vulnerability.id,
            advisory_id=advisory.id,
            matched_version="1.0.0",
            explanation="smoke-graph-pkg 1.0.0 is affected: >= 1.0.0, < 1.0.1 (fixed in 1.0.1)",
            fixed_versions=["1.0.1"],
        )
    )
    session.commit()
    return scan.id, evidence.id, advisory.id


def section_graph() -> list[str]:
    _require_database()
    session = SessionLocal()
    scan_id: Optional[uuid.UUID] = None
    evidence_id: Optional[uuid.UUID] = None
    try:
        scan_id, evidence_id, _advisory_id = _build_graph_fixture(session)

        first = build_graph(session, scan_id)
        second = build_graph(session, str(scan_id))
        assert json.dumps(first, sort_keys=False) == json.dumps(second, sort_keys=False), (
            "build_graph is not byte-identical across calls"
        )

        assert first["scan_id"] == str(scan_id)
        assert len(first["nodes"]) == 1 + 2 + 1, (
            f"node count must be 1 + packages + vulns: {len(first['nodes'])}"
        )
        assert {node["ring"] for node in first["nodes"]} <= {0, 1, 2}, (
            f"unexpected ring: {[node['ring'] for node in first['nodes']]}"
        )
        node_ids = {node["id"] for node in first["nodes"]}
        for link in first["links"]:
            assert link["source"] in node_ids and link["target"] in node_ids, (
                f"dangling link endpoint: {link}"
            )
        assert len(first["links"]) == 3, f"expected 3 links: {first['links']}"

        rings = {node["type"]: node["ring"] for node in first["nodes"]}
        assert rings == {"PROJECT": 0, "PACKAGE": 1, "VULNERABILITY": 2}, rings

        project_node = next(node for node in first["nodes"] if node["type"] == "PROJECT")
        assert project_node["radius"] == 40.0, f"project radius: {project_node['radius']}"
        assert project_node["direct_exposure_count"] == 1, (
            f"project exposure should count vulnerable packages: {project_node}"
        )

        vulnerable = next(
            node
            for node in first["nodes"]
            if node["type"] == "PACKAGE" and node["direct_exposure_count"] == 1
        )
        assert vulnerable["radius"] == 23.0, f"package radius: {vulnerable['radius']}"
        assert vulnerable["severity"] == "CRITICAL", f"package severity: {vulnerable}"
        assert vulnerable["cvss"] == 9.8
        assert vulnerable["status"] == "PINNED"
        assert len(vulnerable["finding_ids"]) == 1, f"finding ids: {vulnerable['finding_ids']}"

        unresolved_node = next(
            node for node in first["nodes"] if node.get("status") == "UNRESOLVED"
        )
        assert unresolved_node["severity"] == "UNKNOWN", (
            f"an unresolved package must never look safe: {unresolved_node}"
        )
        assert unresolved_node["direct_exposure_count"] == 0

        cve_node = next(node for node in first["nodes"] if node["type"] == "VULNERABILITY")
        assert cve_node["radius"] == round(9.8 * 3, 2), f"cve radius: {cve_node['radius']}"
        assert cve_node["severity"] == "CRITICAL"
        assert cve_node["direct_exposure_count"] == 1
        assert len(cve_node["source_ids"]) == 2, f"source ids: {cve_node['source_ids']}"
        assert cve_node["finding_ids"], "the CVE node must expose its finding ids"

        summary = first["summary"]
        assert summary["packages"] == 2
        assert summary["vulnerable_packages"] == 1
        assert summary["vulnerabilities"] == 1
        assert summary["findings"] == 1
        assert summary["unresolved"] == 1
        assert summary["severity"]["CRITICAL"] == 1
        assert set(summary["severity"]) == {
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
            "NONE",
            "UNKNOWN",
        }, f"severity histogram keys: {sorted(summary['severity'])}"

        ordering = [(node["ring"], node["label"]) for node in first["nodes"]]
        assert ordering == sorted(ordering), f"nodes are not ordered by (ring, label): {ordering}"

        try:
            build_graph(session, uuid.uuid4())
        except ScanNotFound:
            pass
        else:
            raise AssertionError("an unknown scan id must raise ScanNotFound")

        try:
            build_graph(session, "not-a-uuid")
        except ScanNotFound:
            pass
        else:
            raise AssertionError("a malformed scan id must raise ScanNotFound")

        return [
            f"4 nodes / 3 links across rings 0-2 for scan {scan_id}",
            "radii 40.0 / 23.0 / 29.4 and the severity histogram verified",
            "two consecutive calls serialised identically",
        ]
    finally:
        if scan_id is not None:
            session.execute(delete(Scan).where(Scan.id == scan_id))
        if evidence_id is not None:
            session.execute(delete(Evidence).where(Evidence.id == evidence_id))
        session.commit()
        _delete_smoke_advisories(session)
        session.close()


# --- security --------------------------------------------------------------------------


def section_security() -> list[str]:
    long_password = "A" * 100
    stored = hash_password(long_password)
    assert verify_password(long_password, stored), "a 100 character password must round-trip"
    assert not verify_password("wrong", stored), "a wrong password must not verify"
    assert not verify_password(long_password, "not-a-bcrypt-hash"), (
        "a malformed stored hash must fail closed, not raise"
    )
    assert not verify_password(long_password, ""), "an empty hash must fail closed"

    multibyte = "pässwörd-" + "é" * 40  # > 72 bytes once encoded
    assert len(multibyte.encode("utf-8")) > 72
    multibyte_hash = hash_password(multibyte)
    assert verify_password(multibyte, multibyte_hash), (
        "an over-long multibyte password must round-trip"
    )

    subject = str(uuid.uuid4())
    token = create_access_token(subject, "analyst")
    assert set(token) == {"access_token", "token_type", "expires_in", "expires_at"}, (
        f"token envelope drifted: {sorted(token)}"
    )
    assert token["token_type"] == "bearer"
    claims = decode_token(token["access_token"])
    assert claims["sub"] == subject and claims["role"] == "analyst", f"claims wrong: {claims}"
    assert claims["exp"] > claims["iat"]

    expired = create_access_token(subject, "viewer", expires_minutes=-1)
    try:
        decode_token(expired["access_token"])
    except jwt.ExpiredSignatureError:
        pass
    else:
        raise AssertionError("an expired token must raise ExpiredSignatureError")

    try:
        decode_token(token["access_token"][:-4] + "abcd")
    except jwt.PyJWTError:
        pass
    else:
        raise AssertionError("a tampered token must be rejected")

    assert role_rank("admin") > role_rank("analyst") > role_rank("viewer"), "role ladder broken"
    assert role_rank("nope") < 0 and role_rank(None) < 0, "unknown roles must rank below viewer"

    return [
        "bcrypt round-trips a 100 char password and an 89 byte multibyte password",
        "malformed hashes fail closed; expired and tampered tokens are rejected",
        "role ladder admin > analyst > viewer verified",
    ]


# --- api -------------------------------------------------------------------------------


def _port_is_open(host: str, port: int, timeout: float = 0.75) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def section_api() -> list[str]:
    if not _port_is_open("127.0.0.1", 8000):
        raise SectionSkipped(
            "no server is listening on 127.0.0.1:8000 - start it with "
            '`python -m uvicorn api.main:app --host 127.0.0.1 --port 8000` '
            "and re-run this section"
        )

    import httpx

    notes: list[str] = []
    with httpx.Client(base_url=API_BASE_URL, timeout=90.0) as client:
        health = client.get("/api/health")
        assert health.status_code == 200, f"/api/health -> {health.status_code}"
        health_body = health.json()
        for key in ("status", "offline_guard", "limits"):
            assert key in health_body, f"/api/health is missing '{key}': {sorted(health_body)}"
        notes.append(
            f"/api/health (anonymous) status={health_body['status']} "
            f"detail_level={health_body.get('detail_level', 'full')}"
        )
        login = client.post(
            "/api/auth/login", json={"username": "admin", "password": "admin123"}
        )
        assert login.status_code == 200, f"/api/auth/login -> {login.status_code} {login.text}"
        token = login.json().get("access_token")
        assert token, f"no access_token in the login response: {login.json()}"
        headers = {"Authorization": f"Bearer {token}"}

        full = client.get("/api/health", headers=headers).json()
        assert (full.get("database") or {}).get("ok") is True, f"unhealthy database: {full}"
        notes.append(f"/api/health (token) ollama_reachable={full["ollama"].get("reachable")}")

        bad_login = client.post(
            "/api/auth/login", json={"username": "admin", "password": "wrong"}
        )
        assert bad_login.status_code == 401, (
            f"a wrong password must be rejected: {bad_login.status_code}"
        )

        manifest = "flask==2.0.1\nrequests>=2.0\npyyaml==5.3.1\n"
        created = client.post(
            "/api/scans",
            headers=headers,
            json={"content": manifest, "filename": "smoke-api-requirements.txt"},
        )
        assert created.status_code in (200, 201), (
            f"/api/scans -> {created.status_code} {created.text}"
        )
        scan = created.json()
        scan_id = scan.get("id")
        assert scan_id, f"the scan response carries no id: {scan}"
        stats = scan.get("stats") or {}
        assert stats.get("pinned") == 2, f"expected pinned=2: {stats}"
        assert stats.get("unresolved") == 1, f"expected unresolved=1: {stats}"
        notes.append(f"/api/scans created {scan_id} stats={stats}")

        listing = client.get("/api/scans", headers=headers)
        assert listing.status_code == 200, f"/api/scans (GET) -> {listing.status_code}"

        detail = client.get(f"/api/scans/{scan_id}", headers=headers)
        assert detail.status_code == 200, f"/api/scans/{{id}} -> {detail.status_code}"

        findings = client.get(f"/api/scans/{scan_id}/findings", headers=headers)
        assert findings.status_code == 200, f"/api/scans/{{id}}/findings -> {findings.status_code}"
        findings_body = findings.json()
        assert "items" in findings_body and "total" in findings_body, (
            f"findings payload shape: {sorted(findings_body)}"
        )
        notes.append(f"/api/scans/{{id}}/findings total={findings_body['total']}")

        graph = client.get(f"/api/scans/{scan_id}/graph", headers=headers)
        assert graph.status_code == 200, f"/api/scans/{{id}}/graph -> {graph.status_code}"
        graph_body = graph.json()
        graph_ids = {node["id"] for node in graph_body["nodes"]}
        for link in graph_body["links"]:
            assert link["source"] in graph_ids and link["target"] in graph_ids, (
                f"dangling link in the API graph payload: {link}"
            )
        notes.append(
            f"/api/scans/{{id}}/graph nodes={len(graph_body['nodes'])} "
            f"links={len(graph_body['links'])}"
        )

        if findings_body["items"]:
            finding_id = findings_body["items"][0]["id"]
            enrich = client.post(f"/api/findings/{finding_id}/enrich", headers=headers)
            assert enrich.status_code == 200, (
                f"/api/findings/{{id}}/enrich -> {enrich.status_code} {enrich.text}"
            )
            envelope = enrich.json()
            assert envelope["status"] in ("ok", "unavailable"), envelope
            assert envelope["source"] in ("model", "fallback", "cache"), envelope
            assert envelope["result"]["threat_vector"], envelope
            notes.append(
                f"/api/findings/{{id}}/enrich status={envelope['status']} "
                f"source={envelope['source']}"
            )
        else:
            notes.append("/api/findings/{id}/enrich skipped - this scan produced no findings")

        catalog = client.get("/api/catalog/status", headers=headers)
        assert catalog.status_code == 200, f"/api/catalog/status -> {catalog.status_code}"

        audit = client.get("/api/audit", headers=headers)
        assert audit.status_code == 200, f"/api/audit -> {audit.status_code} {audit.text}"

        unauthenticated = client.get("/api/audit")
        assert unauthenticated.status_code == 401, (
            f"/api/audit must require authentication: {unauthenticated.status_code}"
        )

        index = client.get("/")
        assert index.status_code == 200, f"GET / -> {index.status_code}"

    return notes


_SECTION_FUNCTIONS: dict[str, Callable[[], list[str]]] = {
    "parser": section_parser,
    "matcher": section_matcher,
    "dedupe": section_dedupe,
    "importer": section_importer,
    "ollama": section_ollama,
    "graph": section_graph,
    "security": section_security,
    "api": section_api,
}


def _selected_sections(only: Optional[str]) -> list[str]:
    if not only:
        return list(SECTIONS)
    requested = [item.strip().lower() for item in only.split(",") if item.strip()]
    unknown = [item for item in requested if item not in _SECTION_FUNCTIONS]
    if unknown:
        raise SystemExit(
            f"unknown section(s): {', '.join(unknown)}. "
            f"Valid sections: {', '.join(SECTIONS)}"
        )
    return [section for section in SECTIONS if section in requested]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="AirSCA smoke tests - the project's verification harness."
    )
    parser.add_argument(
        "--only",
        default=None,
        help=f"comma-separated subset of sections to run ({', '.join(SECTIONS)})",
    )
    arguments = parser.parse_args(argv)
    sections = _selected_sections(arguments.only)

    install_offline_guard()
    settings = get_settings()
    print("AirSCA smoke tests")
    print(f"  database : {settings.database_url_safe()}")
    print(f"  datasets : {settings.DATASETS_DIR}")
    print(f"  sections : {', '.join(sections)}")
    print("")

    skipped: list[str] = []
    for section in sections:
        started = time.perf_counter()
        try:
            notes = _SECTION_FUNCTIONS[section]()
        except SectionSkipped as exc:
            skipped.append(section)
            print(f"SKIP {section} - {exc}")
            print("")
            continue
        except AssertionError as exc:
            print(f"FAIL {section} - {exc}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001 - report, never traceback-dump silently
            print(
                f"ERROR {section} - {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )
            raise
        elapsed = (time.perf_counter() - started) * 1000
        print(f"PASS {section} ({elapsed:.0f} ms)")
        for note in notes:
            print(f"  - {note}")
        print("")

    ran = [section for section in sections if section not in skipped]
    print(f"{len(ran)} section(s) passed, {len(skipped)} skipped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
