"""Tests for ``scripts/airsca_scan.py``: output formats and exit codes.

The CLI is driven in-process (``run(argv, session_factory=...)``) against the isolated
temporary schema seeded with the golden catalog, so no live data is read or written.
"""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
from typing import Any

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "airsca_scan.py"
_spec = importlib.util.spec_from_file_location("airsca_scan", _SCRIPT)
assert _spec and _spec.loader
airsca_scan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(airsca_scan)


def _run(isolated_db: Any, *argv: str, stdin: bytes | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = airsca_scan.run(
        list(argv),
        session_factory=isolated_db.session_factory,
        stdout=out,
        stderr=err,
        stdin=io.BytesIO(stdin) if stdin is not None else None,
    )
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def manifest(tmp_path: Path, seeded: None) -> Path:
    path = tmp_path / "requirements.txt"
    path.write_text("urllib3==1.26.4\ndjango==3.1.2\nrequests>=2.0\nsafe-pkg==1.0\n", "utf-8")
    return path


def test_table_output_and_exit_code_1_on_findings(isolated_db: Any, manifest: Path) -> None:
    code, out, _err = _run(isolated_db, str(manifest))
    assert code == 1
    assert "CVE-2099-0001" in out and "urllib3==1.26.4" in out
    assert "FAIL:" in out and "UNRESOLVED" in out


def test_fail_on_threshold_controls_the_exit_code(isolated_db: Any, tmp_path: Path, seeded: None) -> None:
    only_high = tmp_path / "r.txt"
    only_high.write_text("urllib3==1.26.4\n", "utf-8")  # CVSS 7.5 -> HIGH
    assert _run(isolated_db, str(only_high), "--fail-on", "critical")[0] == 0
    assert _run(isolated_db, str(only_high), "--fail-on", "high")[0] == 1
    assert _run(isolated_db, str(only_high), "--fail-on", "none")[0] == 0


def test_clean_manifest_passes(isolated_db: Any, tmp_path: Path, seeded: None) -> None:
    clean = tmp_path / "clean.txt"
    clean.write_text("safe-pkg==1.0\n", "utf-8")
    code, out, _ = _run(isolated_db, str(clean))
    assert code == 0 and "PASS" in out


def test_fail_on_unresolved(isolated_db: Any, tmp_path: Path, seeded: None) -> None:
    path = tmp_path / "u.txt"
    path.write_text("safe-pkg==1.0\nrequests>=2.0\n", "utf-8")
    assert _run(isolated_db, str(path))[0] == 0
    assert _run(isolated_db, str(path), "--fail-on-unresolved")[0] == 1


def test_json_report_shape(isolated_db: Any, manifest: Path) -> None:
    code, out, _ = _run(isolated_db, str(manifest), "--format", "json")
    report = json.loads(out)
    assert code == report["exit_code"] == 1
    assert report["schema_version"] == 1 and report["tool"]["name"] == "AirSCA"
    summary = report["summary"]
    assert summary["pinned"] == 3 and summary["unresolved"] == 1
    assert summary["vulnerabilities"] >= 2
    ids = {v["id"] for v in report["manifests"][0]["vulnerabilities"]}
    assert {"CVE-2099-0001", "CVE-2099-0003"} <= ids
    entry = next(v for v in report["manifests"][0]["vulnerabilities"] if v["id"] == "CVE-2099-0001")
    assert entry["severity"] == "HIGH"
    assert entry["affected"][0]["fixed_versions"] == ["1.26.5"]
    assert entry["affected"][0]["line"] == 1


def test_json_is_deterministic(isolated_db: Any, manifest: Path) -> None:
    def stable(text: str) -> dict[str, Any]:
        data = json.loads(text)
        data.pop("generated_at")
        data["catalog"].pop("age_days")
        return data

    first = stable(_run(isolated_db, str(manifest), "--format", "json")[1])
    second = stable(_run(isolated_db, str(manifest), "--format", "json")[1])
    assert first == second


def test_sarif_structure(isolated_db: Any, manifest: Path) -> None:
    code, out, _ = _run(isolated_db, str(manifest), "--format", "sarif")
    sarif = json.loads(out)
    assert code == 1
    assert sarif["version"] == "2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "AirSCA"
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    assert run["results"], "expected SARIF results"
    for result in run["results"]:
        assert result["ruleId"] in rules
        assert result["level"] in {"error", "warning", "note"}
        region = result["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert result["partialFingerprints"]["airsca/v1"]
    assert rules["CVE-2099-0003"]["properties"]["security-severity"] == "9.8"
    assert run["invocations"][0]["exitCode"] == 1


def test_output_file_is_written_atomically(isolated_db: Any, manifest: Path, tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    code, out, _ = _run(isolated_db, str(manifest), "--format", "json", "-o", str(target))
    assert code == 1 and out == ""
    assert json.loads(target.read_text("utf-8"))["schema_version"] == 1
    assert not (tmp_path / "report.json.tmp").exists()


def test_directory_stdin_and_utf16_inputs(isolated_db: Any, tmp_path: Path, seeded: None) -> None:
    (tmp_path / "requirements.txt").write_text("urllib3==1.26.4\n", "utf-8")
    assert _run(isolated_db, str(tmp_path))[0] == 1
    assert _run(isolated_db, "-", stdin=b"urllib3==1.26.4\n")[0] == 1
    utf16 = "urllib3==1.26.4\n".encode("utf-16")  # BOM, as written by PowerShell 5.1
    code, out, _ = _run(isolated_db, "--format", "json", "-", stdin=utf16)
    assert code == 1 and json.loads(out)["manifests"][0]["encoding"] == "utf-16"


def test_usage_errors_exit_2(isolated_db: Any, tmp_path: Path) -> None:
    assert _run(isolated_db, str(tmp_path / "missing.txt"))[0] == 2
    assert _run(isolated_db, str(tmp_path))[0] == 2  # directory without requirements.txt
    assert _run(isolated_db, "--format", "xml", "x")[0] == 2
    assert _run(isolated_db, "--ecosystems", "bad name!", "x")[0] == 2
    code, _out, err = _run(isolated_db, str(tmp_path / "missing.txt"))
    assert "Traceback" not in err and err.startswith("airsca: error:")


def test_environment_errors_exit_3(isolated_db: Any, manifest: Path) -> None:
    code, _out, err = _run(isolated_db, str(manifest), "--ecosystems", "NoSuchEcosystem")
    assert code == 3 and "empty" in err

    def broken() -> Any:
        raise RuntimeError("no database")

    out, err_io = io.StringIO(), io.StringIO()
    code = airsca_scan.run(
        [str(manifest)], session_factory=broken, stdout=out, stderr=err_io
    )
    assert code == 3 and "internal error" in err_io.getvalue()
    assert "Traceback" not in err_io.getvalue()
