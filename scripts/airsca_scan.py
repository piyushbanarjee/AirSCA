"""AirSCA command-line scanner: scan requirements files against the local advisory catalog.

Runs without the API server. Output is a text table, JSON (schema_version 1) or SARIF 2.1.0.

    python scripts/airsca_scan.py requirements.txt
    python scripts/airsca_scan.py --format sarif -o airsca.sarif --fail-on high requirements.txt
    python scripts/airsca_scan.py --format json path/to/project

Exit codes:
    0  no vulnerability at or above --fail-on
    1  at least one vulnerability at or above --fail-on (or unresolved lines with
       --fail-on-unresolved)
    2  usage or input error
    3  environment error (database unreachable, catalog empty, internal error)

The scan is read-only and offline: the loopback socket guard is installed before any other
AirSCA module is imported, and the database transaction is rolled back at the end.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable, Optional, TextIO

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from core.offline_guard import install_offline_guard  # noqa: E402

install_offline_guard(force=True)  # before anything that can open a socket

from sqlalchemy import func, select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from core.config import get_settings  # noqa: E402
from db.models import AdvisoryPackage, CatalogImport  # noqa: E402
from services.dedupe import group_advisories  # noqa: E402
from services.matcher import match_packages  # noqa: E402
from services.parser import parse_requirements  # noqa: E402
from services.report import (  # noqa: E402
    FAIL_ON_CHOICES,
    TOOL_VERSION,
    ManifestResult,
    build_report,
    to_sarif,
    to_table,
)

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_ENVIRONMENT = 0, 1, 2, 3
MAX_MANIFESTS = 1000


class UsageError(Exception):
    """A bad argument or unreadable input; reported on one line, exit code 2."""


class EnvironmentFault(Exception):
    """An unusable environment (database, empty catalog); exit code 3."""


def decode_manifest(data: bytes) -> tuple[str, str]:
    """Decode manifest bytes, honouring a BOM (``pip freeze`` on Windows writes UTF-16)."""
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig"), "utf-8-sig"
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32"), "utf-32"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace"), "utf-16"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), "utf-8 (replaced)"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airsca_scan",
        description="Scan requirements manifests against the offline AirSCA advisory catalog.",
    )
    parser.add_argument(
        "manifests",
        nargs="+",
        metavar="MANIFEST",
        help='a requirements file, a directory (uses DIR/requirements.txt), or "-" for stdin',
    )
    parser.add_argument("--format", choices=("table", "json", "sarif"), default="table")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    parser.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default="any")
    parser.add_argument(
        "--fail-on-unresolved",
        action="store_true",
        help="also exit 1 when any line is UNRESOLVED or INVALID",
    )
    parser.add_argument(
        "--ecosystems",
        metavar="LIST",
        help='comma list overriding MATCH_ECOSYSTEMS; "all" consults every ecosystem',
    )
    parser.add_argument("--quiet", action="store_true", help="no warnings on stderr")
    parser.add_argument("--version", action="version", version=f"airsca_scan {TOOL_VERSION}")
    return parser


def _parse_ecosystems(value: Optional[str]) -> Optional[list[str]]:
    """``None`` = use settings. ``[]`` = every ecosystem."""
    if value is None:
        return None
    if value.strip().lower() == "all":
        return []
    tokens = [token.strip() for token in value.split(",") if token.strip()]
    if not 1 <= len(tokens) <= 20:
        raise UsageError("--ecosystems needs 1 to 20 comma-separated names")
    for token in tokens:
        if len(token) > 64 or not all(c.isalnum() or c in ".:_-" for c in token):
            raise UsageError(f"--ecosystems: invalid name {token!r}")
    return tokens


def _read_inputs(
    names: list[str], stdin: Optional[BinaryIO]
) -> list[tuple[str, bytes, Optional[Path]]]:
    """Resolve every MANIFEST argument to ``(display path, bytes, base dir)``."""
    if len(names) > MAX_MANIFESTS:
        raise UsageError(f"at most {MAX_MANIFESTS} manifests per run")
    maximum = get_settings().MAX_UPLOAD_BYTES
    inputs: list[tuple[str, bytes, Optional[Path]]] = []
    for name in names:
        if name == "-":
            source = stdin if stdin is not None else sys.stdin.buffer
            data = source.read(maximum + 1)
            display, base = "<stdin>", None
        else:
            path = Path(name)
            if path.is_dir():
                path = path / "requirements.txt"
            if not path.is_file():
                raise UsageError(f"manifest not found: {path}")
            if path.stat().st_size > maximum:
                raise UsageError(f"{path} is larger than MAX_UPLOAD_BYTES ({maximum} bytes)")
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise UsageError(f"cannot read {path}: {exc.strerror or exc}") from None
            display, base = path.name, path.resolve().parent
        if len(data) > maximum:
            raise UsageError(f"{display} is larger than MAX_UPLOAD_BYTES ({maximum} bytes)")
        inputs.append((display, data, base))
    return inputs


def _catalog_info(session: Session, ecosystems: list[str]) -> dict[str, Any]:
    """Prove the catalog is usable and describe it (read-only)."""
    query = select(func.count()).select_from(AdvisoryPackage)
    if ecosystems:
        query = query.where(AdvisoryPackage.ecosystem.in_(ecosystems))
    count = int(session.scalar(query) or 0)
    if count == 0:
        label = ecosystems if ecosystems else "all"
        raise EnvironmentFault(
            f"the catalog is empty for ecosystems {label}; import an archive with "
            "scripts/import_catalog.py or the admin API"
        )
    last = session.scalars(
        select(CatalogImport).order_by(CatalogImport.created_at.desc()).limit(1)
    ).first()
    last_import = None
    age_days = None
    if last is not None:
        created = last.created_at
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        last_import = {
            "source": last.source,
            "sha256": last.sha256,
            "created_at": created.isoformat() if created else None,
        }
        if created is not None:
            age_days = round((datetime.now(timezone.utc) - created).total_seconds() / 86400, 2)
    return {
        "mode": "database",
        "ecosystems": list(ecosystems),
        "advisory_packages": count,
        "last_import": last_import,
        "age_days": age_days,
    }


def _write_output(text: str, output: Optional[str], stdout: TextIO) -> None:
    if not output:
        stdout.write(text)
        return
    target = Path(output)
    if not target.parent.is_dir():
        raise UsageError(f"output directory does not exist: {target.parent}")
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, target)


def run(
    argv: Optional[list[str]] = None,
    *,
    session_factory: Optional[Callable[[], Session]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    stdin: Optional[BinaryIO] = None,
) -> int:
    """Run the scanner; returns the process exit code."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:  # argparse already printed the message
        return EXIT_OK if exc.code in (0, None) else EXIT_USAGE

    try:
        return _run(args, session_factory, out, err, stdin)
    except UsageError as exc:
        err.write(f"airsca: error: {exc}\n")
        return EXIT_USAGE
    except EnvironmentFault as exc:
        err.write(f"airsca: environment error: {exc}\n")
        return EXIT_ENVIRONMENT
    except Exception as exc:  # noqa: BLE001 - the CLI contract is "no traceback"
        if os.environ.get("AIRSCA_DEBUG") == "1":
            raise
        err.write(f"airsca: internal error: {type(exc).__name__}: {exc}\n")
        return EXIT_ENVIRONMENT


def _run(
    args: argparse.Namespace,
    session_factory: Optional[Callable[[], Session]],
    out: TextIO,
    err: TextIO,
    stdin: Optional[BinaryIO],
) -> int:
    settings = get_settings()
    override = _parse_ecosystems(args.ecosystems)
    ecosystems = override if override is not None else list(settings.MATCH_ECOSYSTEMS)
    inputs = _read_inputs(args.manifests, stdin)

    if session_factory is None:
        from db.session import SessionLocal

        session_factory = SessionLocal

    session = session_factory()
    try:
        try:
            session.connection()
        except Exception as exc:  # noqa: BLE001
            raise EnvironmentFault(
                f"cannot reach the database {settings.database_url_safe()}: "
                f"{type(exc).__name__}"
            ) from None
        catalog = _catalog_info(session, ecosystems)
        if (
            not args.quiet
            and catalog["age_days"] is not None
            and catalog["age_days"] > 30
        ):
            err.write(f"airsca: warning: the catalog was last imported {catalog['age_days']} days ago\n")

        results: list[ManifestResult] = []
        for display, data, base in inputs:
            text, encoding = decode_manifest(data)
            parsed = parse_requirements(text, display)
            matches, match_warnings = match_packages(
                session, parsed.packages, ecosystems or None
            )
            flattened = [m for name in sorted(matches) for m in matches[name]]
            results.append(
                ManifestResult(
                    path=display,
                    data=data,
                    encoding=encoding,
                    parsed=parsed,
                    matches=matches,
                    groups=group_advisories(flattened),
                    warnings=[*parsed.warnings, *match_warnings],
                    base_dir=base,
                )
            )
    finally:
        session.rollback()
        session.close()

    report = build_report(
        results,
        catalog=catalog,
        fail_on=args.fail_on,
        fail_on_unresolved=args.fail_on_unresolved,
    )
    if args.format == "json":
        text_out = json.dumps(report, indent=2, sort_keys=False) + "\n"
    elif args.format == "sarif":
        text_out = json.dumps(to_sarif(report, results), indent=2) + "\n"
    else:
        text_out = to_table(report)
    _write_output(text_out, args.output, out)

    if not args.quiet:
        for result in results:
            for warning in result.warnings[:20]:
                err.write(f"airsca: warning: {result.path}: {warning}\n")
    return int(report["exit_code"])


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
