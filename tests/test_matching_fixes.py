"""Regression tests for the seven matching/engine defects fixed in the production audit.

E1 multi-version pins        E2 withdrawn / rejected advisories   E3 ecosystem scope
E3b NVD ``vulnerable:false`` E4 OSV range semantics               E7 exact pin forms
E8 case-insensitive dedupe

DB-backed tests seed uniquely named packages into the isolated temporary schema only.
"""

from __future__ import annotations

from typing import Any

import pytest
from packaging.version import Version

from core.config import Settings
from db.models import Advisory, AdvisoryPackage
from services.dedupe import group_advisories
from services.importer import normalise_record
from services.matcher import match_packages, version_is_affected
from services.parser import STATUS_PINNED, STATUS_UNRESOLVED, parse_requirements


def _events(*events: dict[str, str], type_: str | None = "ECOSYSTEM") -> list[dict[str, Any]]:
    entry: dict[str, Any] = {"events": list(events)}
    if type_ is not None:
        entry["type"] = type_
    return [entry]


def _seed(
    isolated_db: Any,
    osv_id: str,
    name: str,
    ranges: list[Any],
    *,
    ecosystem: str = "PyPI",
    raw: dict[str, Any] | None = None,
    aliases: list[str] | None = None,
) -> None:
    with isolated_db.session_factory() as session:
        advisory = Advisory(
            osv_id=osv_id,
            aliases=aliases or [],
            summary=osv_id,
            details="",
            cvss_score=7.5,
            cvss_vector=None,
            severity_label="HIGH",
            raw=raw if raw is not None else {},
        )
        advisory.packages.append(
            AdvisoryPackage(ecosystem=ecosystem, norm_name=name, ranges=ranges, versions=[])
        )
        session.add(advisory)
        session.commit()


def _match(isolated_db: Any, manifest: str, ecosystems: list[str] | None = None) -> dict[str, Any]:
    parsed = parse_requirements(manifest)
    with isolated_db.session_factory() as session:
        matches, _warnings = match_packages(session, parsed.packages, ecosystems)
    return matches


# --- E1 --------------------------------------------------------------------------------


def test_e1_two_pins_of_one_distribution_keep_both_findings(isolated_db: Any) -> None:
    _seed(isolated_db, "E1-OLD", "e1pkg", _events({"introduced": "0"}, {"fixed": "2.0"}))
    _seed(isolated_db, "E1-NEW", "e1pkg", _events({"introduced": "3.0"}, {"fixed": "4.0"}))
    matches = _match(
        isolated_db,
        'e1pkg==1.0 ; python_version<"3.10"\ne1pkg==3.5 ; python_version>="3.10"\n',
    )
    found = {(m.osv_id, m.matched_version) for m in matches["e1pkg"]}
    assert found == {("E1-OLD", "1.0"), ("E1-NEW", "3.5")}


# --- E2 --------------------------------------------------------------------------------


def test_e2_withdrawn_advisory_is_not_reported(isolated_db: Any) -> None:
    rng = _events({"introduced": "0"}, {"fixed": "9"})
    _seed(isolated_db, "E2-LIVE", "e2pkg", rng, raw={})
    _seed(isolated_db, "E2-WITHDRAWN", "e2pkg", rng, raw={"withdrawn": "2023-01-01T00:00:00Z"})
    _seed(isolated_db, "CVE-2000-0002", "e2pkg", rng, raw={"cve": {"vulnStatus": "Rejected"}})
    ids = {m.osv_id for m in _match(isolated_db, "e2pkg==1.0\n")["e2pkg"]}
    assert ids == {"E2-LIVE"}


# --- E3 --------------------------------------------------------------------------------


def test_e3_ecosystem_scope_excludes_colliding_nvd_rows(isolated_db: Any) -> None:
    rng = _events({"introduced": "0"}, {"fixed": "9"})
    _seed(isolated_db, "E3-PYPI", "e3pkg", rng, ecosystem="PyPI")
    _seed(isolated_db, "CVE-2000-0003", "e3pkg", rng, ecosystem="NVD")
    scoped = {m.osv_id for m in _match(isolated_db, "e3pkg==1.0\n", ["PyPI"])["e3pkg"]}
    everything = {m.osv_id for m in _match(isolated_db, "e3pkg==1.0\n", None)["e3pkg"]}
    assert scoped == {"E3-PYPI"}
    assert everything == {"E3-PYPI", "CVE-2000-0003"}


def test_e3_setting_defaults_to_pypi_and_parses_strings() -> None:
    assert Settings(_env_file=None).MATCH_ECOSYSTEMS == ["PyPI"]
    assert Settings(_env_file=None, MATCH_ECOSYSTEMS="PyPI, NVD").MATCH_ECOSYSTEMS == [
        "PyPI",
        "NVD",
    ]
    assert Settings(_env_file=None, MATCH_ECOSYSTEMS="").MATCH_ECOSYSTEMS == []


# --- E3b -------------------------------------------------------------------------------


def test_e3b_nvd_non_vulnerable_cpe_matches_are_not_imported() -> None:
    record = {
        "cve": {
            "id": "CVE-2000-0004",
            "descriptions": [{"lang": "en", "value": "x"}],
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:vendor:realprod:1.0:*:*:*:*:*:*:*",
                                },
                                {
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:a:vendor:contextprod:1.0:*:*:*:*:*:*:*",
                                },
                            ]
                        }
                    ]
                }
            ],
        }
    }
    normalised = normalise_record(record)
    assert normalised is not None
    assert [p["norm_name"] for p in normalised["packages"]] == ["realprod"]


# --- E4 --------------------------------------------------------------------------------


def _affected(version: str, ranges: list[Any]) -> bool:
    return version_is_affected(Version(version), ranges, [])[0]


def test_e4_second_introduced_before_fixed_does_not_open_unbounded_range() -> None:
    ranges = _events({"introduced": "1.0"}, {"introduced": "1.5"}, {"fixed": "2.0"})
    assert _affected("1.7", ranges)
    assert not _affected("2.5", ranges)


def test_e4_out_of_order_events_are_sorted() -> None:
    ranges = _events({"fixed": "2.0"}, {"introduced": "1.0"})
    assert _affected("1.5", ranges)
    assert not _affected("2.5", ranges)
    assert not _affected("0.5", ranges)


def test_e4_git_ranges_are_ignored() -> None:
    ranges = _events({"introduced": "0"}, type_="GIT")
    affected, _desc, warnings = version_is_affected(Version("1.0"), ranges, [])
    assert not affected and warnings == []


def test_e4_multiple_intervals_and_last_affected() -> None:
    ranges = _events(
        {"introduced": "0"},
        {"fixed": "1.0"},
        {"introduced": "2.0"},
        {"last_affected": "2.5"},
    )
    assert _affected("0.5", ranges)
    assert not _affected("1.5", ranges)
    assert _affected("2.5", ranges)
    assert not _affected("2.5.1", ranges)


def test_e4_untyped_range_is_treated_as_ecosystem() -> None:
    assert _affected("1.0", _events({"introduced": "0"}, {"fixed": "2"}, type_=None))


def test_e4_unparseable_bound_falls_back_with_warning_and_no_crash() -> None:
    ranges = _events({"introduced": "0"}, {"fixed": "not-a-version"})
    affected, _desc, warnings = version_is_affected(Version("1.0"), ranges, [])
    assert not affected
    assert any("unparseable" in w for w in warnings)


# --- E7 --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "version"),
    [("pkg===1.0", "1.0"), ("pkg==1.0,!=1.0.1", "1.0"), ("pkg==1.0,>=0.5", "1.0")],
)
def test_e7_exact_pin_forms_are_pinned(line: str, version: str) -> None:
    package = parse_requirements(line + "\n").packages[0]
    assert package.status == STATUS_PINNED and package.version == version


@pytest.mark.parametrize("line", ["pkg==1.0,==2.0", "pkg==1.0,>=2.0", "pkg==1.*", "pkg>=1.0"])
def test_e7_non_exact_forms_stay_unresolved(line: str) -> None:
    assert parse_requirements(line + "\n").packages[0].status == STATUS_UNRESOLVED


# --- E8 --------------------------------------------------------------------------------


def test_e8_dedupe_is_case_insensitive() -> None:
    records = [
        {"osv_id": "GHSA-aaaa-bbbb", "aliases": ["cve-2021-1"], "cvss_score": 7.0},
        {"osv_id": "PYSEC-2021-1", "aliases": ["CVE-2021-1"], "cvss_score": 7.0},
    ]
    groups = group_advisories(records)
    assert len(groups) == 1
    assert groups[0].canonical_key == "CVE-2021-1"
    assert len([s for s in groups[0].source_ids if s.upper() == "CVE-2021-1"]) == 1
