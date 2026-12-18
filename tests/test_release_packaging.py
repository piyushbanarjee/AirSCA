"""Tests for release packaging and offline bundle integrity."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

from scripts.build_release import PROJECT_ROOT, build_release_archive, tracked_release_files


def test_tracked_release_files_exclude_secrets_and_dev_artefacts() -> None:
    files = tracked_release_files(PROJECT_ROOT)
    rels = {p.relative_to(PROJECT_ROOT).as_posix() for p in files}
    assert "api/main.py" in rels
    assert "static/AirSCA.html" in rels
    assert "pyproject.toml" in rels
    assert "Dockerfile" in rels
    assert "docker-compose.yml" in rels
    assert "LICENSE" in rels
    assert ".env" not in rels
    assert not any(r.startswith(("tests/", "BLACK_BOOK_DOCUMENTATION/", ".agents/")) for r in rels)


def test_build_release_archive_writes_valid_zip_and_sha256_manifest(tmp_path: Path) -> None:
    archive = build_release_archive(
        root=PROJECT_ROOT,
        output_dir=tmp_path,
        version="1.0.0-test",
        include_wheels=False,
        include_datasets=False,
    )
    assert archive.is_file()
    sidecar = archive.with_suffix(".zip.sha256")
    assert sidecar.is_file()

    expected_hash = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert sidecar.read_text(encoding="utf-8").startswith(expected_hash)

    with zipfile.ZipFile(archive, "r") as zf:
        names = set(zf.namelist())
        assert "airsca-1.0.0-test/SHA256SUMS.txt" in names
        assert "airsca-1.0.0-test/api/main.py" in names
        assert "airsca-1.0.0-test/setup.bat" in names
        assert "airsca-1.0.0-test/setup.sh" in names
        sums = zf.read("airsca-1.0.0-test/SHA256SUMS.txt").decode("utf-8")
        assert "api/main.py" in sums
