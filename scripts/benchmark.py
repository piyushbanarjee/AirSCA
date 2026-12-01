"""AirSCA accuracy benchmark: measures the matching engine and writes the metrics report.

    python scripts/benchmark.py            # writes metrics_results.json and metrics_report.md

How the labels are produced
---------------------------
``reference_affected`` below is an independent implementation of the OSV affected-version
algorithm. It imports only the standard library and ``packaging`` (nothing from
``services/``, ``db/``, ``api/`` or ``core/``) and reads the raw OSV archive
(``datasets/PyPI-all.zip``) directly, so it does not share code or the database with the
engine under test. AirSCA's answers come from ``services.matcher.match_packages`` against the
PostgreSQL catalog (read-only).

What it cannot measure (also written into the report): how complete OSV itself is, accuracy
against third-party scanners (none installed offline), and transitive dependencies.

The run is offline, read-only and compares live table counts before and after.
"""

from __future__ import annotations

import json
import platform
import random
import re
import statistics
import sys
import tempfile
import time
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packaging.version import InvalidVersion, Version  # noqa: E402

SEED = 20261029
ARCHIVE = _ROOT / "datasets" / "PyPI-all.zip"
BENCH_DIR = _ROOT / "datasets" / "benchmark"
RESULTS_JSON = _ROOT / "metrics_results.json"
REPORT_MD = _ROOT / "metrics_report.md"

POPULAR = [
    "django", "flask", "requests", "urllib3", "jinja2", "pyyaml", "pillow", "numpy",
    "cryptography", "werkzeug", "sqlalchemy", "paramiko", "lxml", "aiohttp", "tornado",
    "twisted", "pyjwt", "setuptools", "pip", "certifi", "idna", "scrapy", "celery",
    "ansible", "tensorflow", "torch", "transformers", "pandas", "scipy", "babel",
    "bleach", "markdown", "pygments", "mako", "gunicorn", "uvicorn", "fastapi",
    "starlette", "httpx", "pydantic",
]
RANDOM_NAMES = 200
VERSIONS_PER_NAME = 2


# =========================================================================================
# Independent reference (stdlib + packaging only)
# =========================================================================================


def ref_norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _ver(text: Any) -> Optional[Version]:
    try:
        return Version(str(text).strip())
    except (InvalidVersion, TypeError, ValueError):
        return None


def ref_range_affected(version: Version, range_entry: dict[str, Any]) -> Optional[bool]:
    """OSV spec evaluation of one ECOSYSTEM/SEMVER range. ``None`` = not evaluable."""
    rtype = str(range_entry.get("type") or "ECOSYSTEM").upper()
    if rtype not in ("ECOSYSTEM", "SEMVER"):
        return None
    events: list[tuple[Version, int, str]] = []
    order = {"introduced": 0, "last_affected": 1, "fixed": 2, "limit": 3}
    for event in range_entry.get("events") or []:
        if not isinstance(event, dict):
            continue
        for kind, rank in order.items():
            if kind in event:
                text = str(event[kind])
                bound = Version("0") if (kind == "introduced" and text == "0") else _ver(text)
                if kind == "limit":
                    continue
                if bound is None:
                    return None
                events.append((bound, rank, kind))
    events.sort(key=lambda item: (item[0], item[1]))
    affected = False
    for bound, _rank, kind in events:
        if kind == "introduced":
            if version >= bound:
                affected = True
        elif kind == "fixed":
            if version >= bound:
                affected = False
        elif kind == "last_affected":
            if version > bound:
                affected = False
    return affected


def reference_affected(version_text: str, entry: dict[str, Any]) -> tuple[bool, str]:
    """``(affected, decided_by)`` for one OSV ``affected[]`` entry; decided_by is
    ``versions``, ``range`` or ``none``."""
    pinned = _ver(version_text)
    if pinned is None:
        return False, "none"
    for candidate in entry.get("versions") or []:
        parsed = _ver(candidate)
        if candidate == version_text or (parsed is not None and parsed == pinned):
            return True, "versions"
    for range_entry in entry.get("ranges") or []:
        if isinstance(range_entry, dict) and ref_range_affected(pinned, range_entry):
            return True, "range"
    return False, "none"


class ReferenceIndex:
    """name -> [(osv_id, affected-entry)] for live (non-withdrawn) PyPI advisories."""

    def __init__(self, archive: Path) -> None:
        self.by_name: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
        self.aliases: dict[str, list[str]] = {}
        self.records = 0
        self.withdrawn = 0
        with zipfile.ZipFile(archive) as bundle:
            for name in bundle.namelist():
                if not name.endswith(".json"):
                    continue
                record = json.loads(bundle.read(name))
                if record.get("withdrawn"):
                    self.withdrawn += 1
                    continue
                self.records += 1
                osv_id = str(record["id"])
                self.aliases[osv_id] = [str(a) for a in record.get("aliases") or []]
                for entry in record.get("affected") or []:
                    package = entry.get("package") or {}
                    if str(package.get("ecosystem", "")).split(":")[0] != "PyPI":
                        continue
                    self.by_name[ref_norm(str(package.get("name", "")))].append((osv_id, entry))

    def label(self, name: str, version: str) -> dict[str, str]:
        """advisory id -> decided_by for a (name, version) pin."""
        found: dict[str, str] = {}
        for osv_id, entry in self.by_name.get(name, []):
            hit, via = reference_affected(version, entry)
            if hit and (osv_id not in found or via == "versions"):
                found[osv_id] = via
        return found


# =========================================================================================
# Benchmark dataset
# =========================================================================================


def build_dataset(index: ReferenceIndex) -> list[tuple[str, str]]:
    """Deterministic list of ``(name, version)`` pins drawn from the archive."""
    rng = random.Random(SEED)

    def pool(name: str) -> list[str]:
        versions: set[str] = set()
        for _osv, entry in index.by_name[name]:
            versions.update(str(v) for v in entry.get("versions") or [] if _ver(v))
            for range_entry in entry.get("ranges") or []:
                if isinstance(range_entry, dict):
                    for event in range_entry.get("events") or []:
                        for key in ("fixed", "last_affected"):
                            if isinstance(event, dict) and key in event and _ver(event[key]):
                                versions.add(str(event[key]))  # boundary versions: negatives
        return sorted(versions, key=lambda v: (Version(v), v))

    popular = [n for n in POPULAR if n in index.by_name]
    others = sorted(n for n in index.by_name if n not in set(popular) and pool(n))
    chosen = popular + rng.sample(others, min(RANDOM_NAMES, len(others)))
    pins: list[tuple[str, str]] = []
    for name in chosen:
        versions = pool(name)
        if not versions:
            continue
        for version in rng.sample(versions, min(VERSIONS_PER_NAME, len(versions))):
            pins.append((name, version))
    return pins


# =========================================================================================
# Measurement
# =========================================================================================


def _prf(tp: int, fp: int, fn: int) -> dict[str, Optional[float]]:
    def ratio(num: int, den: int) -> Optional[float]:
        return round(num / den, 4) if den else None

    return {
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
    }


def _manifest(pins: list[tuple[str, str]]) -> str:
    return "".join(f"{name}=={version}\n" for name, version in pins)


def evaluate_engine(
    session: Any, pins: list[tuple[str, str]], truth: dict[tuple[str, str], dict[str, str]],
    ecosystems: Optional[list[str]],
) -> dict[str, Any]:
    from services.matcher import match_packages
    from services.parser import parse_requirements

    parsed = parse_requirements(_manifest(pins))
    matches, warnings = match_packages(session, parsed.packages, ecosystems)
    predicted: dict[tuple[str, str], set[str]] = defaultdict(set)
    for name, results in matches.items():
        for result in results:
            predicted[(name, result.matched_version)].add(result.osv_id)

    tp = fp = fn = 0
    by_via = {"versions": [0, 0], "range": [0, 0]}  # [found, total]
    pin_tp = pin_fp = pin_fn = pin_tn = 0
    fp_examples: list[str] = []
    fn_examples: list[str] = []
    for key in sorted(set(pins)):
        expected = truth[key]
        got = predicted.get(key, set())
        for osv_id, via in expected.items():
            by_via[via][1] += 1
            if osv_id in got:
                by_via[via][0] += 1
        hit = set(expected) & got
        tp += len(hit)
        extra = got - set(expected)
        missing = set(expected) - got
        fp += len(extra)
        fn += len(missing)
        if extra and len(fp_examples) < 5:
            fp_examples.append(f"{key[0]}=={key[1]}: {sorted(extra)[:3]}")
        if missing and len(fn_examples) < 5:
            fn_examples.append(f"{key[0]}=={key[1]}: {sorted(missing)[:3]}")
        if expected and got:
            pin_tp += 1
        elif got and not expected:
            pin_fp += 1
        elif expected and not got:
            pin_fn += 1
        else:
            pin_tn += 1

    pin_total = pin_tp + pin_fp + pin_fn + pin_tn
    return {
        "ecosystems": ecosystems if ecosystems else "all",
        "advisory_level": {"tp": tp, "fp": fp, "fn": fn, **_prf(tp, fp, fn)},
        "pin_level": {
            "tp": pin_tp, "fp": pin_fp, "fn": pin_fn, "tn": pin_tn,
            **_prf(pin_tp, pin_fp, pin_fn),
            "accuracy": round((pin_tp + pin_tn) / pin_total, 4) if pin_total else None,
        },
        "recall_by_decision": {
            via: {"found": found, "total": total,
                  "recall": round(found / total, 4) if total else None}
            for via, (found, total) in by_via.items()
        },
        "false_positive_examples": fp_examples,
        "false_negative_examples": fn_examples,
        "warnings": len(warnings),
        "_matches": matches,
    }


def dedupe_metrics(matches: dict[str, list[Any]]) -> dict[str, Any]:
    from services.dedupe import group_advisories

    flattened = [m for name in sorted(matches) for m in matches[name]]
    distinct_ids = {m.osv_id.upper() for m in flattened}
    groups = group_advisories(flattened)
    multi_cve = sum(
        1 for g in groups if len({s for s in g.source_ids if s.upper().startswith("CVE-")}) > 1
    )
    return {
        "distinct_advisory_ids": len(distinct_ids),
        "vulnerability_groups": len(groups),
        "reduction": round(1 - len(groups) / len(distinct_ids), 4) if distinct_ids else None,
        "groups_with_multiple_cve_ids": multi_cve,
    }


MANUAL_CASES: list[tuple[str, str, list[dict[str, Any]], bool]] = [
    ("introduced 0 / fixed 2.0.3 - boundary fixed", "2.0.3",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.3"}]}], False),
    ("introduced 0 / fixed 2.0.3 - just below", "2.0.2",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.3"}]}], True),
    ("introduced 2.0.0 - below introduced", "1.9",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.3"}]}], False),
    ("last_affected is inclusive", "1.5",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"last_affected": "1.5"}]}], True),
    ("just above last_affected", "1.5.1",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"last_affected": "1.5"}]}], False),
    ("second introduced before fixed", "2.5",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"introduced": "1.5"}, {"fixed": "2.0"}]}], False),
    ("events out of order", "1.5",
     [{"type": "ECOSYSTEM", "events": [{"fixed": "2.0"}, {"introduced": "1.0"}]}], True),
    ("two disjoint intervals - gap", "1.5",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"}, {"fixed": "3.0"}]}], False),
    ("two disjoint intervals - second", "2.5",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}, {"introduced": "2.0"}, {"fixed": "3.0"}]}], True),
    ("GIT range is not a version range", "1.0",
     [{"type": "GIT", "events": [{"introduced": "0"}]}], False),
    ("pre-release below fixed", "2.0rc1",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}], True),
    ("epoch ordering", "1!1.0",
     [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}], False),
]

PARSER_CASES: list[tuple[str, str]] = [
    ("flask==2.0.1", "PINNED"),
    ("Django==3.1.2  # comment", "PINNED"),
    ("urllib3==1.26.4 ; python_version<'3.12'", "PINNED"),
    ("pkg===1.0", "PINNED"),
    ("pkg==1.0,!=1.0.1", "PINNED"),
    ("django>=3.2", "UNRESOLVED"),
    ("requests==2.*", "UNRESOLVED"),
    ("pkg==1.0,==2.0", "UNRESOLVED"),
    ("numpy", "UNRESOLVED"),
    ("-r other.txt", "SKIPPED"),
    ("-e .", "SKIPPED"),
    ("git+https://example.com/x.git#egg=y", "SKIPPED"),
    ("!!!bad==", "INVALID"),
    ("# only a comment", "SKIPPED"),
]


def manual_and_parser_metrics() -> dict[str, Any]:
    from packaging.version import Version as V

    from services.matcher import version_is_affected
    from services.parser import parse_requirements

    manual_rows = []
    engine_ok = ref_ok = 0
    for label, version, ranges, expected in MANUAL_CASES:
        engine = version_is_affected(V(version), ranges, [])[0]
        reference = bool(ref_range_affected(V(version), ranges[0]))
        engine_ok += engine == expected
        ref_ok += reference == expected
        manual_rows.append({"case": label, "expected": expected, "airsca": engine, "reference": reference})

    parser_rows = []
    parser_ok = 0
    for line, expected in PARSER_CASES:
        got = parse_requirements(line + "\n").packages[0].status
        parser_ok += got == expected
        parser_rows.append({"line": line, "expected": expected, "got": got})
    return {
        "manual_cases": {"n": len(MANUAL_CASES), "airsca_pass": engine_ok, "reference_pass": ref_ok,
                         "rows": manual_rows},
        "parser_cases": {"n": len(PARSER_CASES), "pass": parser_ok, "rows": parser_rows},
    }


def reachability_metrics() -> dict[str, Any]:
    from services.reachability import evaluate_reachability, extract_imports

    truth = {"requests": True, "urllib3": True, "django": False, "pyyaml": False, "jinja2": False}
    files = {
        "app/main.py": "import requests\n# import django\nQ = 'import yaml'\n",
        "app/net/http.py": "import urllib3 as u3\n",
        ".venv/lib/x.py": "import django\nimport yaml\nimport jinja2\n",
    }
    with tempfile.TemporaryDirectory(prefix="airsca_bench_") as tmp:
        root = Path(tmp)
        for rel, text in files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, "utf-8")
        scan = extract_imports(root)
        result = evaluate_reachability(list(truth), scan)
    predicted = {k: bool(v) for k, v in result.packages.items()}
    tp = sum(1 for k, v in truth.items() if v and predicted.get(k))
    tn = sum(1 for k, v in truth.items() if not v and not predicted.get(k))
    fp = sum(1 for k, v in truth.items() if not v and predicted.get(k))
    fn = sum(1 for k, v in truth.items() if v and not predicted.get(k))
    return {
        "n": len(truth), "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        **_prf(tp, fp, fn),
        "accuracy": round((tp + tn) / len(truth), 4),
        "noise_reduction_percentage": result.to_dict().get("noise_reduction_percentage"),
    }


def performance_metrics(session: Any, pins: list[tuple[str, str]]) -> dict[str, Any]:
    from services.dedupe import group_advisories
    from services.matcher import match_packages
    from services.parser import parse_requirements

    sizes = {"small": 20, "medium": 200, "large": len(pins)}
    rows = {}
    for label, size in sizes.items():
        text = _manifest(pins[:size])
        samples = []
        for _ in range(7):
            start = time.perf_counter()
            parsed = parse_requirements(text)
            matches, _w = match_packages(session, parsed.packages, ["PyPI"])
            group_advisories([m for n in sorted(matches) for m in matches[n]])
            samples.append((time.perf_counter() - start) * 1000)
        samples.sort()
        rows[label] = {
            "pins": min(size, len(pins)),
            "runs": len(samples),
            "p50_ms": round(statistics.median(samples), 1),
            "max_ms": round(samples[-1], 1),
        }
    return rows


def live_counts(session: Any) -> dict[str, int]:
    from sqlalchemy import text

    return {
        t: int(session.execute(text(f"SELECT count(*) FROM public.{t}")).scalar_one())
        for t in ("advisories", "advisory_packages", "users", "scans", "findings", "evidences")
    }


# =========================================================================================
# Report
# =========================================================================================


def _pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value * 100:.2f}%"


def render(results: dict[str, Any]) -> str:
    d, m = results["dataset"], results["machine"]
    scoped, wide = results["engine"]["pypi_only"], results["engine"]["all_ecosystems"]
    lines = [
        "# AirSCA accuracy report",
        "",
        f"Generated {results['generated_at']} by `scripts/benchmark.py` (seed {d['seed']}). "
        "Every number below is read from `metrics_results.json`; nothing is typed by hand.",
        "",
        "## What was measured",
        "",
        "AirSCA's matcher is compared with an independent reference implementation of the OSV "
        "affected-version algorithm (`reference_affected` in `scripts/benchmark.py`: standard "
        "library and `packaging` only, reading the raw OSV archive directly). The question "
        "answered is: *for a pinned package version, does AirSCA report exactly the advisories "
        "that the OSV data says affect it?*",
        "",
        "## Dataset",
        "",
        f"- Source archive: `{d['archive']}` ({d['advisories_live']} live OSV records, "
        f"{d['advisories_withdrawn']} withdrawn records excluded)",
        f"- Sampled pins: {d['pins']} ({d['distinct_names']} distinct packages, "
        f"{d['popular_names']} from a fixed popular list, the rest random)",
        f"- Reference-labelled (pin, advisory) positives: {d['positive_pairs']}; "
        f"pins with at least one advisory: {d['vulnerable_pins']} of {d['pins']}",
        "- Versions are drawn from advisory `versions` lists and from `fixed` / `last_affected` "
        "boundaries. Because the pool comes from advisories, the sample is skewed towards "
        f"vulnerable pins: only {results['engine']['pypi_only']['pin_level']['tn']} pins have "
        "no advisory, so the pin-level accuracy and the true-negative side are weakly "
        "tested. Read the pair-level precision and recall, and the range-decided row, "
        "with that in mind.",
        "",
        "## Matching accuracy (default configuration: PyPI only)",
        "",
        "| Level | TP | FP | FN | TN | Precision | Recall | F1 | Accuracy |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    a, p = scoped["advisory_level"], scoped["pin_level"]
    lines.append(
        f"| (pin, advisory) pairs | {a['tp']} | {a['fp']} | {a['fn']} | - | {_pct(a['precision'])} "
        f"| {_pct(a['recall'])} | {_pct(a['f1'])} | - |"
    )
    lines.append(
        f"| pins (vulnerable or not) | {p['tp']} | {p['fp']} | {p['fn']} | {p['tn']} | "
        f"{_pct(p['precision'])} | {_pct(p['recall'])} | {_pct(p['f1'])} | {_pct(p['accuracy'])} |"
    )
    lines += [
        "",
        "### Caveat on circularity",
        "",
        "Most positives are decided by OSV's explicit `versions` lists, which the reference and "
        "AirSCA both read first. The range-decided row is the independent check of the range "
        "logic:",
        "",
        "| Decided by | Reference positives | Found by AirSCA | Recall |",
        "|---|---|---|---|",
    ]
    for via, row in scoped["recall_by_decision"].items():
        lines.append(f"| {via} | {row['total']} | {row['found']} | {_pct(row['recall'])} |")
    lines += [
        "",
        "## Effect of the ecosystem scope (`MATCH_ECOSYSTEMS`)",
        "",
        "| Configuration | TP | FP | FN | Precision | Recall |",
        "|---|---|---|---|---|---|",
    ]
    for label, block in (("PyPI only (default)", scoped), ("all ecosystems (legacy)", wide)):
        adv = block["advisory_level"]
        lines.append(
            f"| {label} | {adv['tp']} | {adv['fp']} | {adv['fn']} | {_pct(adv['precision'])} "
            f"| {_pct(adv['recall'])} |"
        )
    lines += ["", "The extra false positives in the legacy row are NVD products whose CPE name "
              "equals a PyPI package name."]
    if scoped["false_positive_examples"] or scoped["false_negative_examples"]:
        lines += ["", "### Disagreements in the default configuration (first 5 each)", ""]
        lines += [f"- FP: {x}" for x in scoped["false_positive_examples"]]
        lines += [f"- FN: {x}" for x in scoped["false_negative_examples"]]
    dd = results["dedupe"]
    lines += [
        "",
        "## Deduplication",
        "",
        f"- Distinct advisory ids matched: {dd['distinct_advisory_ids']}",
        f"- Vulnerability groups after alias union: {dd['vulnerability_groups']} "
        f"(reduction {_pct(dd['reduction'])})",
        f"- Groups that merged more than one CVE id: {dd['groups_with_multiple_cve_ids']} "
        "(alias chains can join distinct CVEs; review these if non-zero)",
    ]
    mc, pc = results["manual_cases"], results["parser_cases"]
    lines += [
        "",
        "## Hand-derived cases",
        "",
        f"- Range-evaluation cases: AirSCA {mc['airsca_pass']}/{mc['n']}, "
        f"reference {mc['reference_pass']}/{mc['n']}",
        f"- Parser classification cases: {pc['pass']}/{pc['n']}",
    ]
    failed = [r for r in mc["rows"] if r["airsca"] != r["expected"]]
    failed_parser = [r for r in pc["rows"] if r["got"] != r["expected"]]
    for row in failed:
        lines.append(f"  - AirSCA differs: {row['case']} (expected {row['expected']})")
    for row in failed_parser:
        lines.append(f"  - parser differs: `{row['line']}` expected {row['expected']} got {row['got']}")
    r = results["reachability"]
    lines += [
        "",
        "## Reachability (golden project, n = %d)" % r["n"],
        "",
        f"TP {r['tp']}, TN {r['tn']}, FP {r['fp']}, FN {r['fn']}; precision {_pct(r['precision'])}, "
        f"recall {_pct(r['recall'])}, accuracy {_pct(r['accuracy'])}; "
        f"noise reduction {r['noise_reduction_percentage']}%. The set is tiny and constructed, "
        "so these figures show the logic works on the intended cases, not general accuracy.",
        "",
        "## Performance",
        "",
        "Parse + match + group, PostgreSQL catalog, PyPI only. Medians of repeated runs on one "
        "machine; they vary between runs and machines.",
        "",
        "| Manifest | Pins | Runs | p50 (ms) | Max (ms) |",
        "|---|---|---|---|---|",
    ]
    for label, row in results["performance"].items():
        lines.append(f"| {label} | {row['pins']} | {row['runs']} | {row['p50_ms']} | {row['max_ms']} |")
    lines += [
        "",
        f"Machine: {m['platform']}, Python {m['python']}.",
        "",
        "## Safety check",
        "",
        f"Live table counts before and after the run were identical: {results['live_counts_unchanged']}.",
        "",
        "## Not measured",
        "",
    ]
    lines += [f"- {item}" for item in results["unmeasured"]]
    return "\n".join(lines) + "\n"


# =========================================================================================


def main() -> int:
    from core.offline_guard import install_offline_guard

    install_offline_guard(force=True)
    from db.session import SessionLocal

    if not ARCHIVE.is_file():
        print(f"benchmark: archive not found: {ARCHIVE}", file=sys.stderr)
        return 3

    print("loading reference index ...", flush=True)
    index = ReferenceIndex(ARCHIVE)
    pins = build_dataset(index)
    truth = {key: index.label(*key) for key in set(pins)}
    BENCH_DIR.mkdir(parents=True, exist_ok=True)
    (BENCH_DIR / "requirements.txt").write_text(_manifest(pins), "utf-8")
    (BENCH_DIR / "selection.json").write_text(
        json.dumps({"seed": SEED, "popular": POPULAR, "random_names": RANDOM_NAMES,
                    "versions_per_name": VERSIONS_PER_NAME, "pins": len(pins)}, indent=2), "utf-8")

    session = SessionLocal()
    try:
        before = live_counts(session)
        print("evaluating engine ...", flush=True)
        scoped = evaluate_engine(session, pins, truth, ["PyPI"])
        wide = evaluate_engine(session, pins, truth, None)
        dedupe = dedupe_metrics(scoped.pop("_matches"))
        wide.pop("_matches")
        print("timing ...", flush=True)
        perf = performance_metrics(session, pins)
        after = live_counts(session)
    finally:
        session.rollback()
        session.close()

    cases = manual_and_parser_metrics()
    results: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "dataset": {
            "seed": SEED,
            "archive": ARCHIVE.name,
            "advisories_live": index.records,
            "advisories_withdrawn": index.withdrawn,
            "pins": len(pins),
            "distinct_names": len({n for n, _ in pins}),
            "popular_names": len([n for n in POPULAR if n in {p[0] for p in pins}]),
            "positive_pairs": sum(len(v) for v in truth.values()),
            "vulnerable_pins": sum(1 for v in truth.values() if v),
        },
        "engine": {"pypi_only": scoped, "all_ecosystems": wide},
        "dedupe": dedupe,
        "manual_cases": cases["manual_cases"],
        "parser_cases": cases["parser_cases"],
        "reachability": reachability_metrics(),
        "performance": perf,
        "machine": {"platform": platform.platform(), "python": platform.python_version()},
        "live_counts_unchanged": before == after,
        "unmeasured": [
            "Completeness of the OSV data itself: the benchmark checks fidelity to OSV, not "
            "whether OSV knows every real vulnerability.",
            "Comparison with pip-audit or osv-scanner: neither is installed, and neither can "
            "be installed offline here.",
            "Transitive dependencies and lockfile formats: only pinned requirements.txt lines "
            "are in scope.",
            "NVD-derived matching quality: NVD records are keyed by CPE product names, so they "
            "are excluded from the default scope; the all-ecosystems row shows their cost.",
            "Baseline engine before the fixes: the project is not under version control and no "
            "snapshot of the old matcher was kept, so no measured before/after exists.",
        ],
    }
    RESULTS_JSON.write_text(json.dumps(results, indent=2), "utf-8")
    REPORT_MD.write_text(render(results), "utf-8")
    print(f"wrote {RESULTS_JSON.name} and {REPORT_MD.name}")
    return 0 if before == after else 1


if __name__ == "__main__":
    sys.exit(main())
