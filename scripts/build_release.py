"""Package AirSCA into a reproducible offline release ZIP with SHA-256 checksums.

Run on a connected build machine to prepare a sneakernet transfer bundle:

    python scripts/build_release.py --include-wheels --include-datasets

The resulting archive excludes ``.env``, ``.venv``, caches and development-only
artefacts, and writes ``SHA256SUMS.txt`` inside the bundle as well as a ``.sha256``
sidecar next to the ZIP.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Iterable, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VERSION = "1.0.0"

#: Tracked prefixes/files excluded from runtime release bundles.
EXCLUDE_PREFIXES = (".git/", "tests/", "docs/", "BLACK_BOOK_DOCUMENTATION/", "Black_Book_Enhanced/")


def tracked_release_files(root: Path = PROJECT_ROOT) -> list[Path]:
    """Return tracked repository files suitable for a runtime release archive."""
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    files: list[Path] = []
    for raw in proc.stdout.splitlines():
        rel = raw.strip().replace("\\", "/")
        if not rel or rel.startswith(EXCLUDE_PREFIXES):
            continue
        candidate = root / rel
        if candidate.is_file():
            files.append(candidate)
    return sorted(files)


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest of *path* in bounded chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_wheelhouse(requirements: Path, dest: Path) -> list[Path]:
    """Download pinned runtime wheels into *dest* using the active interpreter."""
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "download",
            "--disable-pip-version-check",
            "-r",
            str(requirements),
            "-d",
            str(dest),
        ],
        check=True,
    )
    return sorted(p for p in dest.iterdir() if p.is_file())


def build_release_archive(
    *,
    root: Path = PROJECT_ROOT,
    output_dir: Path | None = None,
    version: str = DEFAULT_VERSION,
    include_wheels: bool = False,
    include_datasets: bool = False,
    extra_files: Iterable[tuple[Path, str]] = (),
) -> Path:
    """Assemble ``airsca-<version>-offline.zip`` and its ``.sha256`` sidecar."""
    out_dir = output_dir or (root / "dist")
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_name = f"airsca-{version}-offline.zip"
    archive_path = out_dir / archive_name
    prefix = f"airsca-{version}"

    entries: list[tuple[Path, str]] = []
    for path in tracked_release_files(root):
        rel = path.relative_to(root).as_posix()
        entries.append((path, rel))

    if include_datasets:
        datasets_dir = root / "datasets"
        if datasets_dir.is_dir():
            for archive in sorted(datasets_dir.glob("*.zip")):
                entries.append((archive, f"datasets/{archive.name}"))

    for src, rel in extra_files:
        entries.append((src, rel.replace("\\", "/")))

    with tempfile.TemporaryDirectory(prefix="airsca_rel_") as tmpdir:
        if include_wheels:
            wheel_dir = Path(tmpdir) / "wheelhouse"
            for wheel in download_wheelhouse(root / "requirements.txt", wheel_dir):
                entries.append((wheel, f"wheelhouse/{wheel.name}"))

        checksum_lines: list[str] = []
        seen_rel: set[str] = set()
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for src, rel in entries:
                if rel in seen_rel:
                    continue
                seen_rel.add(rel)
                zf.write(src, f"{prefix}/{rel}")
                checksum_lines.append(f"{sha256_file(src)}  {rel}")
            zf.writestr(f"{prefix}/SHA256SUMS.txt", "\n".join(checksum_lines) + "\n")

    sidecar = archive_path.with_suffix(".zip.sha256")
    sidecar.write_text(f"{sha256_file(archive_path)}  {archive_name}\n", encoding="utf-8")
    return archive_path


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build an AirSCA offline release ZIP.")
    parser.add_argument("--version", default=DEFAULT_VERSION, help="Release version label.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT / "dist",
        help="Directory where the archive is written (default: dist/).",
    )
    parser.add_argument(
        "--include-wheels",
        action="store_true",
        help="Download runtime wheels from requirements.txt into wheelhouse/.",
    )
    parser.add_argument(
        "--include-datasets",
        action="store_true",
        help="Bundle datasets/*.zip advisory archives inside the release ZIP.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    archive = build_release_archive(
        output_dir=args.output_dir,
        version=args.version,
        include_wheels=args.include_wheels,
        include_datasets=args.include_datasets,
    )
    print(f"Built {archive} ({archive.stat().st_size:,} bytes)")
    print(f"SHA-256 sidecar: {archive.with_suffix('.zip.sha256')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
