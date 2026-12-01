"""Automated QA for AST-based import reachability.

Two layers:

* pure unit tests of :mod:`services.reachability` (no database);
* end-to-end API tests that drive ``POST /api/scans`` with ``fastapi.testclient`` against
  a hermetic temporary schema seeded with its own mock catalog (see ``tests/conftest.py``),
  using the Golden Dataset: five vulnerable pins, of which only ``requests`` and
  ``urllib3`` are imported by the project's code.

The golden test scores the classifier against ground truth with a confusion matrix and
prints the table (visible with ``pytest -s``).
"""

from __future__ import annotations

import itertools
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Iterator, NoReturn, Optional

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.pool import NullPool

import services.reachability as reach
from core.config import PROJECT_ROOT, Settings, get_settings
from db.models import AuditLog, User
from services.project_roots import OUTSIDE_ROOTS_DETAIL
from services.reachability import (
    UNREACHABLE_REASON,
    ImportScanResult,
    ProjectPathError,
    analyze_project,
    evaluate_reachability,
    extract_imports,
)
from tests.conftest import (
    APP_DB_APPLICATION_NAME,
    GOLDEN_CATALOG,
    GOLDEN_FILES,
    IsolatedDatabase,
    write_tree,
)

#: Ground truth for the Golden Dataset, keyed by PEP 503 canonical name.
GROUND_TRUTH: dict[str, bool] = {
    "requests": True,
    "urllib3": True,
    "django": False,
    "pyyaml": False,
    "jinja2": False,
}

GOLDEN_VERSIONS: dict[str, str] = {name: version for name, version, *_ in GOLDEN_CATALOG}


@pytest.fixture
def scratch(allowed_project_root: Path) -> Iterator[Path]:
    """An empty temporary directory inside the allowed project root, removed afterwards."""
    with tempfile.TemporaryDirectory(prefix="airsca_unit_", dir=allowed_project_root) as directory:
        yield Path(directory)


def _write(root: Path, rel: str, text: str) -> None:
    write_tree(root, {rel: text})


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# --- unit tests: extraction ------------------------------------------------------------


def test_alias_and_submodule_normalization(scratch: Path) -> None:
    _write(
        scratch,
        "mod.py",
        "import numpy as np\n"
        "import os.path\n"
        "from requests.adapters import HTTPAdapter\n"
        "from a.b import c as d\n",
    )
    result = extract_imports(scratch)
    assert {"numpy", "os", "requests", "a"} <= result.modules
    assert "np" not in result.modules and "d" not in result.modules
    assert {"os.path", "requests.adapters", "requests.adapters.HTTPAdapter", "a.b.c"} <= (
        result.qualified
    )
    assert result.files_scanned == 1 and result.files_failed_parse == 0


def test_relative_imports_excluded(scratch: Path) -> None:
    _write(
        scratch,
        "pkg/mod.py",
        "from . import sibling\nfrom .yaml_utils import load\nfrom ..django import x\n",
    )
    result = extract_imports(scratch)
    assert result.modules == set()
    assert result.qualified == set()


def test_decoys_excluded_and_skipped_dirs(golden_project: Path) -> None:
    result = extract_imports(golden_project)
    assert {"requests", "urllib3"} <= result.modules
    lowered = {name.lower() for name in result.modules}
    assert lowered.isdisjoint({"django", "yaml", "jinja2"}), result.modules
    expected_files = [
        rel
        for rel in GOLDEN_FILES
        if rel.endswith(".py") and not rel.startswith((".venv/", "node_modules/"))
    ]
    assert result.files_scanned == len(expected_files) == 7
    assert result.files_failed_parse == 0
    assert result.truncated is False


def test_dynamic_imports_detected(scratch: Path) -> None:
    _write(
        scratch,
        "dyn.py",
        "import importlib\n"
        "from importlib import import_module\n"
        'importlib.import_module("x")\n'
        'importlib.import_module("p.q")\n'
        '__import__("z")\n'
        'import_module("w")\n'
        'name = "nope"\n'
        "importlib.import_module(name)\n"
        'importlib.import_module(".rel", "pkg")\n',
    )
    result = extract_imports(scratch)
    assert {"x", "p", "z", "w", "importlib"} <= result.modules
    assert "p.q" in result.qualified
    assert "nope" not in result.modules and "rel" not in result.modules


def test_conditional_imports_count(scratch: Path) -> None:
    _write(
        scratch,
        "cond.py",
        "from typing import TYPE_CHECKING\n"
        "if TYPE_CHECKING:\n"
        "    import tc_only\n"
        "def f() -> None:\n"
        "    import inner_mod\n"
        "try:\n"
        "    import ujson\n"
        "except ImportError:\n"
        "    pass\n",
    )
    result = extract_imports(scratch)
    assert {"tc_only", "inner_mod", "ujson", "typing"} <= result.modules


def test_syntax_error_falls_back_to_regex(scratch: Path) -> None:
    _write(scratch, "legacy.py", 'print "hi"\nimport django\nfrom yaml import load\n')
    _write(scratch, "ok.py", "import requests\n")
    result = extract_imports(scratch)
    assert {"django", "yaml", "requests"} <= result.modules
    assert result.files_failed_parse == 1
    assert result.files_scanned == 2
    assert any("legacy.py" in warning and "SyntaxError" in warning for warning in result.warnings)


def test_invalid_path_raises(scratch: Path) -> None:
    with pytest.raises(ProjectPathError):
        extract_imports(scratch / "does-not-exist")
    file_path = scratch / "file.py"
    file_path.write_text("import os\n", encoding="utf-8")
    with pytest.raises(ProjectPathError):
        extract_imports(file_path)


# --- unit tests: evaluation ------------------------------------------------------------


def test_empty_flagged_list() -> None:
    result = evaluate_reachability([], {"requests"})
    assert result.total == 0
    assert result.noise_reduction_percentage == 0.0
    assert result.packages == {}


def test_zero_of_n_reachable() -> None:
    result = evaluate_reachability(["a", "b", "c"], set())
    assert result.packages == {"a": False, "b": False, "c": False}
    assert result.reachable == 0 and result.unreachable == 3
    assert result.noise_reduction_percentage == 100.0
    assert all(detail.reason == UNREACHABLE_REASON for detail in result.details.values())


def test_mapping_pyyaml_and_pillow(scratch: Path) -> None:
    _write(scratch, "img.py", "import yaml\nfrom PIL import Image\n")
    result = analyze_project(scratch, ["PyYAML", "Pillow", "Django"])
    assert result.packages == {"PyYAML": True, "Pillow": True, "Django": False}
    assert result.details["PyYAML"].matched_import == "yaml"
    assert result.details["Pillow"].matched_import == "PIL"
    assert result.details["PyYAML"].reason == "imported as yaml in img.py"
    assert result.noise_reduction_percentage == round(1 / 3 * 100, 2)


def test_dotted_mapping_protobuf() -> None:
    result = evaluate_reachability(["protobuf"], {"google.protobuf.message"})
    assert result.packages == {"protobuf": True}


def test_flagged_dedup_by_canonical_name() -> None:
    result = evaluate_reachability(["PyYAML", "pyyaml", "PYYAML", " "], {"yaml"})
    assert result.total == 1
    assert result.packages == {"PyYAML": True}


def test_golden_dataset_unit(golden_project: Path) -> None:
    result = analyze_project(
        golden_project, ["urllib3", "requests", "Django", "PyYAML", "Jinja2"]
    )
    assert result.packages == {
        "urllib3": True,
        "requests": True,
        "Django": False,
        "PyYAML": False,
        "Jinja2": False,
    }
    assert result.total == 5 and result.reachable == 2 and result.unreachable == 3
    assert result.noise_reduction_percentage == 60.0
    assert result.complete is True
    for name in ("Django", "PyYAML", "Jinja2"):
        assert result.details[name].reason == UNREACHABLE_REASON
    assert result.details["urllib3"].reason == "imported as urllib3 in app/net/http.py"
    assert result.details["requests"].reason.startswith("imported as requests in app/")
    payload = result.to_dict()
    assert payload["noise_reduction_percentage"] == 60.0
    assert payload["packages"]["Django"] is False


def test_scan_result_accepts_plain_set_and_dataclass() -> None:
    scan = ImportScanResult(modules={"requests"}, qualified={"requests"})
    assert evaluate_reachability(["requests"], scan).packages == {"requests": True}
    assert evaluate_reachability(["requests"], {"requests.adapters"}).packages == {
        "requests": True
    }


# --- API tests: golden dataset ---------------------------------------------------------


def _findings(client: TestClient, token: str, scan_id: str, **params: Any) -> dict[str, Any]:
    response = client.get(
        f"/api/scans/{scan_id}/findings",
        params={"limit": 200, **params},
        headers=_auth(token),
    )
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def test_golden_dataset_scan_end_to_end(
    client: TestClient, analyst_token: str, golden_project: Path
) -> None:
    response = client.post(
        "/api/scans", json={"project_path": str(golden_project)}, headers=_auth(analyst_token)
    )
    assert response.status_code == 201, response.text
    scan = response.json()
    scan_id = scan["id"]
    stats = scan["stats"]

    assert scan["evidence"]["filename"] == "requirements.txt"
    assert stats["total_vulnerabilities"] == 5
    assert stats["reachable_vulnerabilities"] == 2
    assert stats["noise_reduction_percentage"] == 60.0
    reachability = stats["reachability"]
    assert reachability["analyzed"] is True
    assert reachability["complete"] is True
    assert reachability["project_path"] == str(golden_project)
    assert reachability["noise_reduction_percentage"] == 60.0
    assert reachability["packages"] == GROUND_TRUTH
    assert reachability["files_scanned"] == 7

    listing = _findings(client, analyst_token, scan_id)
    assert listing["total"] == 5
    predicted: dict[str, bool] = {}
    for item in listing["items"]:
        name = item["package"]["norm_name"]
        predicted[name] = item["is_reachable"]
        assert item["is_reachable"] is GROUND_TRUTH[name], (name, item["is_reachable"])
        if item["is_reachable"]:
            assert str(item["reachability_reason"]).startswith("imported as "), item
        else:
            assert item["reachability_reason"] == UNREACHABLE_REASON, item
    assert set(predicted) == set(GROUND_TRUTH)

    # Confusion matrix against ground truth ("positive" = reachable).
    tp = sum(1 for n, p in predicted.items() if p and GROUND_TRUTH[n])
    tn = sum(1 for n, p in predicted.items() if not p and not GROUND_TRUTH[n])
    fp = sum(1 for n, p in predicted.items() if p and not GROUND_TRUTH[n])
    fn = sum(1 for n, p in predicted.items() if not p and GROUND_TRUTH[n])
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    accuracy = _ratio(tp + tn, tp + tn + fp + fn)
    f1 = _ratio(2 * tp, 2 * tp + fp + fn)

    outcome = {(True, True): "TP", (False, False): "TN", (True, False): "FP", (False, True): "FN"}
    print("\n\nReachability golden dataset - per package")
    print(f"  {'package':<10} | {'expected':<9} | {'predicted':<9} | outcome")
    print(f"  {'-' * 10}-+-{'-' * 9}-+-{'-' * 9}-+--------")
    for name in GROUND_TRUTH:
        expected = GROUND_TRUTH[name]
        got = predicted[name]
        print(f"  {name:<10} | {str(expected):<9} | {str(got):<9} | {outcome[(got, expected)]}")
    print("\nReachability golden dataset - metrics")
    print(f"  TP={tp}  TN={tn}  FP={fp}  FN={fn}")
    print(f"  precision={precision:.4f}  recall={recall:.4f}  accuracy={accuracy:.4f}  F1={f1:.4f}")
    print(
        f"  total_vulnerabilities={stats['total_vulnerabilities']}  "
        f"reachable_vulnerabilities={stats['reachable_vulnerabilities']}  "
        f"noise_reduction_percentage={stats['noise_reduction_percentage']}"
    )

    assert (tp, tn, fp, fn) == (2, 3, 0, 0)
    assert precision == recall == accuracy == f1 == 1.0

    unreachable = _findings(client, analyst_token, scan_id, reachable="false")
    assert unreachable["total"] == 3
    assert {item["package"]["norm_name"] for item in unreachable["items"]} == {
        "django",
        "pyyaml",
        "jinja2",
    }
    reachable = _findings(client, analyst_token, scan_id, reachable="true")
    assert reachable["total"] == 2
    assert {item["package"]["norm_name"] for item in reachable["items"]} == {
        "requests",
        "urllib3",
    }
    assert _findings(client, analyst_token, scan_id)["total"] == 5  # nothing is hidden

    detail = client.get(f"/api/scans/{scan_id}", headers=_auth(analyst_token))
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    assert detail_body["stats"]["total_vulnerabilities"] == 5
    assert detail_body["stats"]["reachable_vulnerabilities"] == 2
    assert detail_body["stats"]["noise_reduction_percentage"] == 60.0
    rows = {row["norm_name"]: row for row in detail_body["packages"]}
    assert set(rows) == set(GROUND_TRUTH)
    for name, expected in GROUND_TRUTH.items():
        assert rows[name]["is_reachable"] is expected, rows[name]

    history = client.get("/api/scans", params={"limit": 200}, headers=_auth(analyst_token))
    assert history.status_code == 200, history.text
    entry = next(item for item in history.json()["items"] if item["id"] == scan_id)
    assert entry["stats"]["noise_reduction_percentage"] == 60.0

    graph = client.get(f"/api/scans/{scan_id}/graph", headers=_auth(analyst_token))
    assert graph.status_code == 200, graph.text
    nodes = {node["key"]: node for node in graph.json()["nodes"]}
    for name, expected in GROUND_TRUTH.items():
        node = nodes[f"pkg:{name}@{GOLDEN_VERSIONS[name]}"]
        assert node["is_reachable"] is expected, node
    vulnerability_flags = sorted(
        node["is_reachable"] for node in nodes.values() if node["type"] == "VULNERABILITY"
    )
    assert vulnerability_flags == [False, False, False, True, True]


def test_scan_without_project_path(
    client: TestClient, analyst_token: str, golden_project: Path
) -> None:
    content = (golden_project / "requirements.txt").read_text(encoding="utf-8")
    response = client.post(
        "/api/scans",
        json={"content": content, "filename": "requirements.txt"},
        headers=_auth(analyst_token),
    )
    assert response.status_code == 201, response.text
    stats = response.json()["stats"]
    assert stats["reachability"]["analyzed"] is False
    assert stats["noise_reduction_percentage"] == 0.0
    assert stats["reachable_vulnerabilities"] == stats["total_vulnerabilities"] == 5
    listing = _findings(client, analyst_token, response.json()["id"])
    assert listing["total"] == 5
    assert all(item["is_reachable"] is True for item in listing["items"])


def test_multipart_project_path(
    client: TestClient, analyst_token: str, golden_project: Path
) -> None:
    form_only = client.post(
        "/api/scans", data={"project_path": str(golden_project)}, headers=_auth(analyst_token)
    )
    assert form_only.status_code == 201, form_only.text
    assert form_only.json()["stats"]["noise_reduction_percentage"] == 60.0

    manifest = (golden_project / "requirements.txt").read_bytes()
    multipart = client.post(
        "/api/scans",
        data={"project_path": str(golden_project)},
        files={"file": ("requirements.txt", manifest, "text/plain")},
        headers=_auth(analyst_token),
    )
    assert multipart.status_code == 201, multipart.text
    assert multipart.json()["stats"]["noise_reduction_percentage"] == 60.0
    assert multipart.json()["stats"]["reachability"]["packages"] == GROUND_TRUTH


def test_nonexistent_project_path_returns_400(
    client: TestClient, analyst_token: str, scratch: Path
) -> None:
    headers = _auth(analyst_token)
    missing = client.post(
        "/api/scans", json={"project_path": str(scratch / "missing")}, headers=headers
    )
    assert missing.status_code == 400, missing.text
    assert "does not exist" in missing.json()["detail"]

    a_file = scratch / "requirements.txt"
    a_file.write_text("requests==2.25.0\n", encoding="utf-8")
    not_dir = client.post("/api/scans", json={"project_path": str(a_file)}, headers=headers)
    assert not_dir.status_code == 400, not_dir.text
    assert "is not a directory" in not_dir.json()["detail"]

    empty_dir = scratch / "empty"
    empty_dir.mkdir()
    no_manifest = client.post(
        "/api/scans", json={"project_path": str(empty_dir)}, headers=headers
    )
    assert no_manifest.status_code == 400, no_manifest.text
    assert "requirements.txt" in no_manifest.json()["detail"]

    nothing = client.post("/api/scans", json={}, headers=headers)
    assert nothing.status_code == 400, nothing.text


def test_viewer_cannot_scan(client: TestClient, viewer_token: str) -> None:
    response = client.post(
        "/api/scans",
        json={"content": "requests==2.25.0\n", "filename": "requirements.txt"},
        headers=_auth(viewer_token),
    )
    assert response.status_code == 403, response.text


def test_reachability_failure_is_fail_safe(
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*args: Any, **kwargs: Any) -> NoReturn:
        raise RuntimeError("boom")

    monkeypatch.setattr("api.routers.scans.extract_imports", boom)
    response = client.post(
        "/api/scans", json={"project_path": str(golden_project)}, headers=_auth(analyst_token)
    )
    assert response.status_code == 201, response.text
    body = response.json()
    stats = body["stats"]
    assert stats["reachability"]["analyzed"] is False
    assert stats["noise_reduction_percentage"] == 0.0
    assert stats["reachable_vulnerabilities"] == stats["total_vulnerabilities"] == 5
    assert any(
        "reachability analysis failed (RuntimeError: boom)" in warning
        for warning in body["warnings"]
    ), body["warnings"]
    listing = _findings(client, analyst_token, body["id"])
    assert listing["total"] == 5
    assert all(item["is_reachable"] is True for item in listing["items"])


# --- hardening: helpers ----------------------------------------------------------------


def _set_env(monkeypatch: pytest.MonkeyPatch, **values: str) -> None:
    """Override settings for one test (restored by monkeypatch + ``fresh_settings``)."""
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()


def _scan_golden(client: TestClient, token: str, project: Path) -> dict[str, Any]:
    response = client.post(
        "/api/scans", json={"project_path": str(project)}, headers=_auth(token)
    )
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def _assert_fail_safe(body: dict[str, Any], client: TestClient, token: str) -> None:
    """An incomplete or failed analysis must hide nothing: every finding stays reachable."""
    stats = body["stats"]
    assert stats["reachability"]["analyzed"] is False, stats["reachability"]
    assert stats["reachability"]["complete"] is False, stats["reachability"]
    assert stats["noise_reduction_percentage"] == 0.0
    assert stats["reachable_vulnerabilities"] == stats["total_vulnerabilities"] == 5
    listing = _findings(client, token, body["id"])
    assert listing["total"] == 5
    assert all(item["is_reachable"] is True for item in listing["items"])


def _guarded_read_bytes(
    predicate: Callable[[Path], bool], exc: BaseException
) -> Callable[[Path], bytes]:
    original = reach._read_bytes

    def wrapper(path: Path) -> bytes:
        if predicate(path):
            raise exc
        return original(path)

    return wrapper


def _make_dir_link(link: Path, target: Path) -> None:
    """A directory junction (Windows) or symlink at *link* -> *target*; skip if impossible."""
    errors: list[str] = []
    if os.name == "nt":
        try:
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
            return
        except (OSError, NotImplementedError, AttributeError, ImportError) as exc:
            errors.append(f"CreateJunction: {exc!r}")
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError, AttributeError) as exc:
        errors.append(f"symlink: {exc!r}")
    pytest.skip("cannot create a directory junction or symlink: " + "; ".join(errors))


def _remove_dir_link(link: Path) -> None:
    """Remove the link itself, never what it points to."""
    if not (os.path.islink(link) or os.path.isjunction(link)):
        return
    if os.name == "nt":
        os.rmdir(link)
    else:
        os.unlink(link)


# --- hardening: A. oversized and unreadable files ---------------------------------------


def test_oversized_file_streamed(scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reach, "MAX_FILE_BYTES", 64)
    _write(scratch, "big.py", "# " + "x" * 200 + "\nimport yaml\n")
    _write(scratch, "small.py", "import os\n")
    monkeypatch.setattr(
        reach,
        "_read_bytes",
        _guarded_read_bytes(
            lambda path: path.name == "big.py",
            AssertionError("big.py must be streamed, not read whole for the AST"),
        ),
    )
    result = analyze_project(scratch, ["PyYAML"])
    assert result.packages == {"PyYAML": True}
    assert result.complete is True
    assert result.files_regex_scanned == 1
    assert result.files_scanned == 2
    assert result.files_skipped == 0
    assert any(
        "big.py" in warning and "streaming line-based scan" in warning
        for warning in result.warnings
    ), result.warnings


def test_stream_long_line_chunks(scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A line longer than the stream chunk is read in pieces and later lines still count."""
    monkeypatch.setattr(reach, "_STREAM_CHUNK_BYTES", 32)
    target = scratch / "minified.py"
    target.write_bytes(b"x = '" + b"a" * 500 + b"'\nimport django\n\xff\xfe broken\n")
    assert reach._stream_regex_imports(target) == {"django"}


def test_fallback_ceiling_incomplete(
    scratch: Path,
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reach, "MAX_FILE_BYTES", 64)
    monkeypatch.setattr(reach, "MAX_FALLBACK_FILE_BYTES", 128)
    huge = "import yaml\n" + "#" * 200 + "\n"
    _write(scratch, "huge.py", huge)
    scan = extract_imports(scratch)
    assert scan.truncated is True
    assert "yaml" not in scan.modules
    assert any(
        "huge.py" in reason and "REACHABILITY_MAX_FALLBACK_FILE_BYTES" in reason
        for reason in scan.incomplete_reasons
    ), scan.incomplete_reasons
    assert analyze_project(scratch, ["PyYAML"]).complete is False

    _set_env(
        monkeypatch,
        REACHABILITY_MAX_FILE_BYTES="64",
        REACHABILITY_MAX_FALLBACK_FILE_BYTES="128",
    )
    _write(golden_project, "app/huge.py", huge)
    body = _scan_golden(client, analyst_token, golden_project)
    _assert_fail_safe(body, client, analyst_token)
    reasons = body["stats"]["reachability"]["incomplete_reasons"]
    assert any("app/huge.py" in reason for reason in reasons), reasons


def test_unreadable_file_incomplete(
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        reach,
        "_read_bytes",
        _guarded_read_bytes(
            lambda path: path.name == "http.py",
            PermissionError(13, "Permission denied (simulated)"),
        ),
    )
    scan = extract_imports(golden_project)
    assert scan.truncated is True
    assert scan.files_skipped == 0
    assert any(
        "app/net/http.py" in warning and "PermissionError" in warning
        for warning in scan.warnings
    ), scan.warnings

    body = _scan_golden(client, analyst_token, golden_project)
    _assert_fail_safe(body, client, analyst_token)


# --- hardening: B. directory and time limits --------------------------------------------


def test_max_dirs_incomplete(
    scratch: Path,
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for rel in ("root.py", "a/a.py", "a/b/b.py", "a/b/c/c.py", "a/b/c/d/d.py"):
        _write(scratch, rel, "import os\n")
    monkeypatch.setattr(reach, "MAX_DIRS", 2)
    scan = extract_imports(scratch)
    assert scan.truncated is True
    assert scan.dirs_visited == 3  # the third directory tripped the limit
    assert any("REACHABILITY_MAX_DIRS" in reason for reason in scan.incomplete_reasons)

    _set_env(monkeypatch, REACHABILITY_MAX_DIRS="2")
    body = _scan_golden(client, analyst_token, golden_project)
    _assert_fail_safe(body, client, analyst_token)
    reasons = body["stats"]["reachability"]["incomplete_reasons"]
    assert any("REACHABILITY_MAX_DIRS" in reason for reason in reasons), reasons


def test_walk_timeout_incomplete(
    scratch: Path,
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_clock() -> Callable[[], float]:
        ticks = itertools.count(0.0, 10.0)
        return lambda: next(ticks)

    _write(scratch, "mod.py", "import os\n")
    monkeypatch.setattr(reach, "MAX_WALK_SECONDS", 1.0)
    monkeypatch.setattr(reach, "_monotonic", fake_clock())
    scan = extract_imports(scratch)
    assert scan.truncated is True
    assert any(
        "REACHABILITY_MAX_WALK_SECONDS" in reason for reason in scan.incomplete_reasons
    ), scan.incomplete_reasons

    monkeypatch.setattr(reach, "_monotonic", fake_clock())
    _set_env(monkeypatch, REACHABILITY_MAX_WALK_SECONDS="1")
    body = _scan_golden(client, analyst_token, golden_project)
    _assert_fail_safe(body, client, analyst_token)
    reasons = body["stats"]["reachability"]["incomplete_reasons"]
    assert any("REACHABILITY_MAX_WALK_SECONDS" in reason for reason in reasons), reasons


# --- hardening: C. allow-list -----------------------------------------------------------


def _post_path(client: TestClient, token: str, value: str) -> Any:
    return client.post("/api/scans", json={"project_path": value}, headers=_auth(token))


def test_allow_list_rejections(
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    allowed_project_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside_existing = [tempfile.gettempdir(), "C:\\Windows", str(PROJECT_ROOT)]
    outside_missing = [
        str(Path(tempfile.gettempdir()) / f"airsca_absent_{secrets.token_hex(4)}"),
        "C:\\Windows\\airsca_absent_" + secrets.token_hex(4),
    ]
    traversal = [
        str(golden_project) + "\\..\\..",
        str(allowed_project_root) + "/../" + Path(tempfile.gettempdir()).name,
        "..\\..",
        "projects\\..\\..",
    ]
    for value in outside_existing + outside_missing + traversal:
        response = _post_path(client, analyst_token, value)
        assert response.status_code == 403, (value, response.text)
        # Same status and detail whether the path exists or not: no existence oracle.
        assert response.json()["detail"] == OUTSIDE_ROOTS_DETAIL, (value, response.text)

    def no_resolution(raw: str) -> NoReturn:
        raise AssertionError(f"network/device path was resolved: {raw!r}")

    unc_values = [
        "\\\\server\\share\\x",
        "//server/share/x",
        "\\\\?\\UNC\\server\\share",
        "\\\\?\\C:\\Windows",
        "\\\\.\\C:\\Windows",
    ]
    with monkeypatch.context() as patched:
        patched.setattr("services.project_roots.resolve_candidate", no_resolution)
        patched.setattr("api.routers.scans.resolve_candidate", no_resolution)
        for value in unc_values:
            started = time.perf_counter()
            response = _post_path(client, analyst_token, value)
            elapsed = time.perf_counter() - started
            assert response.status_code == 403, (value, response.text)
            assert response.json()["detail"] == OUTSIDE_ROOTS_DETAIL
            assert elapsed < 5.0, (value, elapsed)

    nul = _post_path(client, analyst_token, str(golden_project) + "\x00x")
    assert nul.status_code == 400, nul.text
    assert "NUL" in nul.json()["detail"]
    too_long = _post_path(client, analyst_token, "a" * 1025)
    assert too_long.status_code == 400, too_long.text
    assert "1024" in too_long.json()["detail"]

    missing = _post_path(client, analyst_token, str(allowed_project_root / "missing"))
    assert missing.status_code == 400, missing.text
    assert "does not exist" in missing.json()["detail"]

    inside = _scan_golden(client, analyst_token, golden_project)
    assert inside["stats"]["noise_reduction_percentage"] == 60.0


def test_allowed_roots_setting_parser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)  # relative roots must not depend on the working directory
    expected_a = os.path.normpath(PROJECT_ROOT / "a")
    expected_b = os.path.normpath(PROJECT_ROOT / "b")

    monkeypatch.setenv("REACHABILITY_ALLOWED_ROOTS", "a; b ;")
    assert Settings(_env_file=None).REACHABILITY_ALLOWED_ROOTS == [expected_a, expected_b]

    monkeypatch.setenv("REACHABILITY_ALLOWED_ROOTS", json.dumps(["a", str(tmp_path)]))
    assert Settings(_env_file=None).REACHABILITY_ALLOWED_ROOTS == [expected_a, str(tmp_path)]

    monkeypatch.setenv("REACHABILITY_ALLOWED_ROOTS", "")
    assert Settings(_env_file=None).REACHABILITY_ALLOWED_ROOTS == []

    monkeypatch.delenv("REACHABILITY_ALLOWED_ROOTS")
    default = Settings(_env_file=None)
    assert default.REACHABILITY_ALLOWED_ROOTS == [os.path.normpath(PROJECT_ROOT / "projects")]
    assert default.REACHABILITY_MAX_FILES == 20000
    assert default.REACHABILITY_MAX_DIRS == 10000
    assert default.REACHABILITY_MAX_WALK_SECONDS == 30.0
    assert default.REACHABILITY_MAX_FILE_BYTES == 2 * 1024 * 1024
    assert default.REACHABILITY_MAX_FALLBACK_FILE_BYTES == 64 * 1024 * 1024

    monkeypatch.setenv("REACHABILITY_MAX_DIRS", "0")
    with pytest.raises(ValueError, match="REACHABILITY_MAX_DIRS"):
        Settings(_env_file=None)


def test_junction_escape(
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    allowed_project_root: Path,
) -> None:
    with tempfile.TemporaryDirectory(prefix="airsca_outside_") as directory:
        outside = Path(directory)
        write_tree(
            outside,
            {
                "requirements.txt": GOLDEN_FILES["requirements.txt"],
                "evil.py": "import yaml\nimport django\n",
            },
        )

        # (a) a link inside the allowed root that points outside it is refused.
        escape = allowed_project_root / f"escape_{secrets.token_hex(4)}"
        _make_dir_link(escape, outside)
        try:
            response = _post_path(client, analyst_token, str(escape))
            assert response.status_code == 403, response.text
            assert response.json()["detail"] == OUTSIDE_ROOTS_DETAIL
        finally:
            _remove_dir_link(escape)

        # (b) a link inside the project that points outside it is not followed.
        linked = golden_project / "linked"
        _make_dir_link(linked, outside)
        try:
            listed = "linked" in next(os.walk(golden_project))[1]
            print(f"\n[junction] os.walk(followlinks=False) lists the link in dirnames: {listed}")
            body = _scan_golden(client, analyst_token, golden_project)
        finally:
            _remove_dir_link(linked)
        assert (outside / "evil.py").is_file()  # the target was never touched

    reachability = body["stats"]["reachability"]
    assert reachability["analyzed"] is True
    assert reachability["complete"] is True
    assert reachability["packages"]["pyyaml"] is False
    assert reachability["packages"]["django"] is False
    assert body["stats"]["noise_reduction_percentage"] == 60.0
    assert any(
        "directory link points outside the project and was not followed" in warning
        for warning in reachability["warnings"]
    ), reachability["warnings"]


def test_projects_listing(
    client: TestClient,
    analyst_token: str,
    viewer_token: str,
    golden_project: Path,
    allowed_project_root: Path,
) -> None:
    hidden = allowed_project_root / ".hidden"
    vendored = allowed_project_root / "node_modules"
    hidden.mkdir()
    vendored.mkdir()
    try:
        response = client.get("/api/projects", headers=_auth(analyst_token))
        assert response.status_code == 200, response.text
        body = response.json()
        assert {"path": str(allowed_project_root), "exists": True} in body["roots"], body
        by_name = {item["name"]: item for item in body["projects"]}
        assert golden_project.name in by_name, body
        entry = by_name[golden_project.name]
        assert entry["has_requirements"] is True
        assert entry["path"] == str(golden_project)
        assert entry["root"] == str(allowed_project_root)
        assert ".hidden" not in by_name and "node_modules" not in by_name
        assert body["truncated"] is False

        denied = client.get("/api/projects", headers=_auth(viewer_token))
        assert denied.status_code == 403, denied.text
    finally:
        hidden.rmdir()
        vendored.rmdir()


def test_audit_records_project_path(
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    isolated_db: IsolatedDatabase,
) -> None:
    scan_id = _scan_golden(client, analyst_token, golden_project)["id"]
    rejected_values = ["C:\\Windows", "\\\\server\\share\\x"]
    for value in rejected_values:
        assert _post_path(client, analyst_token, value).status_code == 403

    with isolated_db.session_factory() as session:
        analyst_id = session.scalars(
            select(User.id).where(User.username == "qa_analyst")
        ).one()
        created = session.scalars(
            select(AuditLog).where(AuditLog.ref == scan_id, AuditLog.action == "scan.create")
        ).all()
        assert len(created) == 1
        assert f"project_path='{golden_project}'" in created[0].detail, created[0].detail
        assert created[0].user_id == analyst_id

        rejected = session.scalars(
            select(AuditLog).where(AuditLog.action == "scan.rejected")
        ).all()
        for value in rejected_values:
            matching = [row for row in rejected if repr(value) in row.detail]
            assert matching, (value, [row.detail for row in rejected])
            assert all(row.user_id == analyst_id for row in matching)


def test_no_transaction_during_walk(
    client: TestClient,
    analyst_token: str,
    golden_project: Path,
    isolated_db: IsolatedDatabase,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = create_engine(get_settings().DATABASE_URL, poolclass=NullPool)
    query = text(
        "SELECT state FROM pg_stat_activity "
        "WHERE application_name = :app AND pid <> pg_backend_pid()"
    )

    def states() -> list[str]:
        with probe.connect() as connection:
            rows = connection.execute(query, {"app": APP_DB_APPLICATION_NAME}).scalars()
            return [str(state) for state in rows]

    try:
        # Control: the probe does see an app-engine session holding an open transaction.
        session = isolated_db.session_factory()
        try:
            session.execute(text("SELECT 1"))
            control = states()
        finally:
            session.close()
        print(f"\n[pg_stat_activity] control (open session after SELECT 1): {control}")
        assert "idle in transaction" in control, control

        recorded: Optional[list[str]] = None
        original = reach._read_bytes

        def probing(path: Path) -> bytes:
            nonlocal recorded
            if recorded is None:
                recorded = states()  # runs inside the walk, in the request's thread
            return original(path)

        monkeypatch.setattr(reach, "_read_bytes", probing)
        body = _scan_golden(client, analyst_token, golden_project)
        print(f"[pg_stat_activity] during the walk: {recorded}")
        assert recorded is not None, "the probe did not run inside the walk"
        assert "idle in transaction" not in recorded, recorded
        assert body["stats"]["noise_reduction_percentage"] == 60.0
    finally:
        probe.dispose()
