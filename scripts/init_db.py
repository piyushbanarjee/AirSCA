"""Bootstrap the AirSCA database.

Scope is deliberately narrow and idempotent:

1. install the offline loopback guard,
2. ``Base.metadata.create_all`` against the configured PostgreSQL database,
2b. idempotent column migration for tables that predate a model change
    (``findings.is_reachable`` / ``findings.reachability_reason``, via
    ``ALTER TABLE ... ADD COLUMN IF NOT EXISTS``; ``create_all`` never alters a table),
3. seed the ``settings`` rows only when the key is absent,
4. print a per-table row-count summary,
5. ensure the project drop zone: create ``projects/`` (with ``projects/README.md``) when it
   is one of ``REACHABILITY_ALLOWED_ROOTS``, and report any other configured root that is
   missing (warning only).

The database and the role are provisioned outside this script; it never issues
``CREATE DATABASE`` or ``CREATE ROLE``. Run it with the project root on ``PYTHONPATH``::

    $env:PYTHONPATH="<project root>"; python scripts\\init_db.py

No default admin account is created by this script.  After running it, create
your administrator account with::

    python scripts/create_admin.py
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow `python scripts\init_db.py` to work whether or not PYTHONPATH is set.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from sqlalchemy import func, select, text  # noqa: E402  (import after sys.path bootstrap)
from sqlalchemy.exc import SQLAlchemyError  # noqa: E402

from core.config import get_settings  # noqa: E402
from core.offline_guard import guard_status, install_offline_guard  # noqa: E402
from db.models import SEVERITY_BANDS, Base, Setting  # noqa: E402
from db.session import check_database, engine, session_scope  # noqa: E402
from services.project_roots import ensure_project_roots  # noqa: E402

def _default_settings() -> dict[str, object]:
    """The settings rows seeded on a fresh database."""
    bands = [{"label": label, "min_score": threshold} for threshold, label in SEVERITY_BANDS]
    bands.extend(
        [
            {"label": "LOW", "min_score": 0.1},
            {"label": "NONE", "min_score": 0.0},
        ]
    )
    return {
        "app_name": "AirSCA",
        "schema_version": 1,
        "staleness_limit_days": 30,
        "severity_bands": bands,
    }


_FINDINGS_MIGRATIONS: tuple[str, ...] = (
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS is_reachable boolean NOT NULL DEFAULT true",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS reachability_reason text",
)


def _migrate_findings_reachability() -> list[str]:
    """Add the reachability columns to an existing ``findings`` table. Idempotent.

    Existing rows read ``is_reachable = true`` (a constant default is metadata-only in
    PostgreSQL 11+). Returns one description line per column, read back from
    ``information_schema.columns``.
    """
    with engine.begin() as connection:
        for statement in _FINDINGS_MIGRATIONS:
            connection.execute(text(statement))
        rows = connection.execute(
            text(
                "SELECT column_name, data_type, column_default, is_nullable "
                "FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'findings' "
                "AND column_name IN ('is_reachable', 'reachability_reason') "
                "ORDER BY column_name"
            )
        ).all()
    return [
        f"findings.{name} {data_type} default={default} nullable={nullable}"
        for name, data_type, default, nullable in rows
    ]


def _seed_settings() -> tuple[list[str], list[str]]:
    """Insert absent settings rows. Returns ``(inserted_keys, kept_keys)``."""
    inserted: list[str] = []
    kept: list[str] = []
    with session_scope() as session:
        present = set(session.scalars(select(Setting.key)).all())
        for key, value in _default_settings().items():
            if key in present:
                kept.append(key)
                continue
            session.add(Setting(key=key, value=value))
            inserted.append(key)
    return inserted, kept


def _table_summary() -> list[tuple[str, int]]:
    """Row count for every table in the metadata, in creation order."""
    summary: list[tuple[str, int]] = []
    with engine.connect() as connection:
        for table in Base.metadata.sorted_tables:
            count = connection.execute(select(func.count()).select_from(table)).scalar_one()
            summary.append((table.name, int(count)))
    return summary


def main() -> int:
    settings = get_settings()
    install_offline_guard()
    guard = guard_status()

    print("AirSCA database initialisation")
    print(f"  database   : {settings.database_url_safe()}")
    print(f"  datasets   : {settings.DATASETS_DIR}")
    print(
        "  offline    : guard "
        f"{'installed' if guard['installed'] else 'not installed'} "
        f"(OFFLINE_MODE={'1' if guard['offline_mode'] else '0'})"
    )

    probe = check_database()
    if not probe["ok"]:
        print("", file=sys.stderr)
        print("ERROR: cannot reach PostgreSQL.", file=sys.stderr)
        print(f"  url   : {probe['url']}", file=sys.stderr)
        print(f"  cause : {probe['error']}", file=sys.stderr)
        print(
            "  hint  : confirm the server is listening and that DATABASE_URL in .env is "
            "correct, then run this script again.",
            file=sys.stderr,
        )
        return 2
    print(f"  server     : {probe['version']}")

    try:
        Base.metadata.create_all(engine)
        print(f"  schema     : create_all ok ({len(Base.metadata.tables)} tables)")

        for line in _migrate_findings_reachability():
            print(f"  migration  : {line}")

        inserted, kept = _seed_settings()
        print(
            "  settings   : "
            f"{len(inserted)} inserted {sorted(inserted)}, "
            f"{len(kept)} already present {sorted(kept)}"
        )

        for line in ensure_project_roots(settings):
            print(f"  projects   : {line}")

        summary = _table_summary()
    except SQLAlchemyError as exc:
        print("", file=sys.stderr)
        print(f"ERROR: database initialisation failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3

    width = max(len(name) for name, _ in summary)
    print("")
    print("  table" + " " * (width - 5) + "   rows")
    print("  " + "-" * width + "   ----")
    for name, count in summary:
        print(f"  {name.ljust(width)}   {count}")

    print("")
    print("  " + "-" * 60)
    print("  Initialisation complete.")
    print("  Run 'python scripts/create_admin.py' to create your admin account.")
    print("  " + "-" * 60)
    print("")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
