"""Shared fixtures for the AirSCA test suite.

Database isolation (hermetic temporary schema)
----------------------------------------------
The API tests never touch the live ``public`` tables. One session-scoped fixture creates a
throwaway PostgreSQL schema ``airsca_test_<12 hex>`` in the configured ``airsca`` database,
builds every table there with ``Base.metadata.create_all`` on an engine whose
``search_path`` is only that schema, and redirects the whole application to it through
``app.dependency_overrides[db.session.get_db]`` (every router and ``core.security`` obtain
their session only through that dependency). The schema is dropped with ``CASCADE`` at
teardown, even when tests fail.

If the role cannot ``CREATE SCHEMA`` the run is aborted (``pytest.exit``) instead of
falling back to the live tables: fail-closed. The per-test-transaction fallback is not
needed because the ``airsca`` role owns the database.

A second, autouse session fixture snapshots the live row counts of ``advisories``,
``advisory_packages``, ``users``, ``scans``, ``findings`` and ``evidences`` before the run
and asserts they are identical afterwards, and that no ``airsca_test_*`` schema is left.

Everything is offline: the catalog the tests match against is seeded into the temporary
schema, and ``TestClient`` drives the app in-process without opening a socket.
"""

from __future__ import annotations

import json
import re
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from api.main import app
from core.config import get_settings
from core.security import hash_password
from db.models import Advisory, AdvisoryPackage, Base, User, severity_from_score
from db.session import engine as live_engine
from db.session import get_db

LIVE_TABLES: tuple[str, ...] = (
    "advisories",
    "advisory_packages",
    "users",
    "scans",
    "findings",
    "evidences",
)

_SCHEMA_PATTERN = re.compile(r"^airsca_test_[0-9a-f]{12}$")

QA_PASSWORD = "qa-pass-123"

#: ``application_name`` of the app engine's connections, so pg_stat_activity can find them.
APP_DB_APPLICATION_NAME = "airsca_pytest_app"

#: The Golden Dataset manifest: five pinned, known-vulnerable distributions.
GOLDEN_REQUIREMENTS: tuple[str, ...] = (
    "urllib3==1.26.4",
    "requests==2.25.0",
    "Django==3.1.2",
    "PyYAML==5.3.1",
    "Jinja2==2.11.2",
)

#: (canonical name, pinned version, first fixed version, CVSS score, CVSS vector)
GOLDEN_CATALOG: tuple[tuple[str, str, str, float, str], ...] = (
    ("urllib3", "1.26.4", "1.26.5", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("requests", "2.25.0", "2.25.1", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    ("django", "3.1.2", "3.1.3", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ("pyyaml", "5.3.1", "5.4", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ("jinja2", "2.11.2", "2.11.3", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
)

#: Golden project source tree: only ``requests`` and ``urllib3`` are really imported.
GOLDEN_FILES: dict[str, str] = {
    "requirements.txt": "\n".join(GOLDEN_REQUIREMENTS) + "\n",
    "app/__init__.py": "",
    "app/main.py": (
        '"""Docs example: from jinja2 import Template is NOT used here."""\n'
        "import requests\n"
        "\n"
        "# import django\n"
        "from .yaml_utils import load\n"
        "\n"
        'QUERY = "import yaml"\n'
        'django_settings = {"DEBUG": False}\n'
    ),
    "app/yaml_utils.py": "def load(text: str) -> str:\n    return text\n",
    "app/net/__init__.py": "",
    "app/net/http.py": "import urllib3 as u3\n",
    "app/net/adapters/__init__.py": "",
    "app/net/adapters/session.py": "from requests.adapters import HTTPAdapter\n",
    # Vendored / tooling trees that traversal must skip.
    ".venv/lib/site-packages/django/__init__.py": "import django\nimport yaml\nimport jinja2\n",
    "node_modules/x.py": "import django\nimport yaml\nimport jinja2\n",
}


def write_tree(root: Path, files: dict[str, str]) -> None:
    """Create every ``relative path -> text`` entry of *files* below *root* (UTF-8)."""
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


# --- live database guard ---------------------------------------------------------------


def live_table_counts() -> dict[str, int]:
    """Row counts of the live ``public`` tables the tests must never change (read-only)."""
    counts: dict[str, int] = {}
    with live_engine.connect() as connection:
        for table in LIVE_TABLES:
            counts[table] = int(
                connection.execute(text(f"SELECT count(*) FROM public.{table}")).scalar_one()
            )
    return counts


def leftover_test_schemas() -> list[str]:
    """Names of ``airsca_test_*`` schemas currently present in the database."""
    with live_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT schema_name FROM information_schema.schemata "
                "WHERE schema_name LIKE 'airsca\\_test\\_%' ORDER BY schema_name"
            )
        ).scalars()
        return [str(name) for name in rows]


@pytest.fixture(scope="session", autouse=True)
def live_db_guard() -> Iterator[dict[str, int]]:
    """Prove the live tables are untouched and no test schema survives the session."""
    before = live_table_counts()
    print(f"\n[live-db-guard] before: {before}")
    yield before
    after = live_table_counts()
    leftovers = leftover_test_schemas()
    print(f"\n[live-db-guard] after:  {after}")
    print(f"[live-db-guard] leftover airsca_test_* schemas: {leftovers}")
    assert after == before, f"live table counts changed: before={before} after={after}"
    assert leftovers == [], f"test schemas were left behind: {leftovers}"


# --- allowed project roots -------------------------------------------------------------


@pytest.fixture(scope="session", autouse=True)
def allowed_project_root() -> Iterator[Path]:
    """A temporary directory that is the only ``REACHABILITY_ALLOWED_ROOTS`` entry.

    Every fixture project (golden, scratch) is created inside it, so folder scans pass the
    allow-list; anything else on the machine is outside it.
    """
    with tempfile.TemporaryDirectory(prefix="airsca_roots_") as directory:
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv("REACHABILITY_ALLOWED_ROOTS", json.dumps([directory]))
            get_settings.cache_clear()
            yield Path(directory).resolve()
        get_settings.cache_clear()


@pytest.fixture(autouse=True)
def fresh_settings() -> Iterator[None]:
    """Re-read settings around every test, so per-test env overrides never leak.

    Per-test overrides use ``monkeypatch.setenv(...)`` followed by
    ``get_settings.cache_clear()``. Autouse fixtures tear down last, so the final clear runs
    after ``monkeypatch`` has restored the environment.
    """
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# --- isolated schema -------------------------------------------------------------------


@dataclass
class IsolatedDatabase:
    """The temporary schema and the engine/session factory bound to it."""

    schema: str
    engine: Engine
    session_factory: sessionmaker[Session]


@pytest.fixture(scope="session")
def isolated_db(live_db_guard: dict[str, int]) -> Iterator[IsolatedDatabase]:
    """Create ``airsca_test_<hex>``, build every table in it, drop it at teardown."""
    settings = get_settings()
    schema = "airsca_test_" + secrets.token_hex(6)
    assert _SCHEMA_PATTERN.match(schema), schema

    admin = create_engine(settings.DATABASE_URL, poolclass=NullPool)
    try:
        with admin.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    except Exception as exc:  # noqa: BLE001 - fail closed, never use the live tables
        admin.dispose()
        pytest.exit(
            f"cannot create an isolated test schema: {exc}; refusing to run against "
            "live tables",
            returncode=2,
        )

    engine: Engine | None = None
    try:
        engine = create_engine(
            settings.DATABASE_URL,
            poolclass=NullPool,
            connect_args={
                "options": f"-csearch_path={schema}",
                "application_name": APP_DB_APPLICATION_NAME,
            },
        )
        with engine.connect() as connection:
            current = connection.execute(text("SELECT current_schema()")).scalar_one()
        assert current == schema, f"search_path did not isolate the session: {current}"
        Base.metadata.create_all(engine)
        factory = sessionmaker(bind=engine, expire_on_commit=False, class_=Session)
        print(f"\n[isolated-db] using temporary schema {schema}")
        yield IsolatedDatabase(schema=schema, engine=engine, session_factory=factory)
    finally:
        if engine is not None:
            engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        admin.dispose()
        print(f"\n[isolated-db] dropped temporary schema {schema}")


@pytest.fixture(scope="session")
def client(isolated_db: IsolatedDatabase) -> Iterator[TestClient]:
    """In-process client whose every database session lives in the temporary schema."""

    def _override_get_db() -> Iterator[Session]:
        session = isolated_db.session_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture(scope="session")
def seeded(isolated_db: IsolatedDatabase) -> None:
    """QA users plus a five-advisory mock catalog, inside the temporary schema only."""
    with isolated_db.session_factory() as session:
        session.add_all(
            [
                User(
                    username="qa_analyst",
                    password_hash=hash_password(QA_PASSWORD),
                    role="analyst",
                ),
                User(
                    username="qa_viewer",
                    password_hash=hash_password(QA_PASSWORD),
                    role="viewer",
                ),
            ]
        )
        for index, (name, version, fixed, score, vector) in enumerate(GOLDEN_CATALOG, 1):
            advisory = Advisory(
                osv_id=f"GHSA-test-000{index}",
                aliases=[f"CVE-2099-000{index}"],
                summary=f"Test vulnerability in {name} {version}",
                details=f"Synthetic advisory for the reachability golden dataset ({name}).",
                cvss_score=score,
                cvss_vector=vector,
                severity_label=severity_from_score(score),
                raw={},
            )
            advisory.packages.append(
                AdvisoryPackage(
                    ecosystem="PyPI",
                    norm_name=name,
                    ranges=[
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": fixed}],
                        }
                    ],
                    versions=[],
                )
            )
            session.add(advisory)
        session.commit()


def _login(client: TestClient, username: str, password: str) -> str:
    response = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    assert isinstance(token, str) and token
    return token


@pytest.fixture(scope="session")
def analyst_token(client: TestClient, seeded: None) -> str:
    """JWT for ``qa_analyst``, obtained through the real login route."""
    return _login(client, "qa_analyst", QA_PASSWORD)


@pytest.fixture(scope="session")
def viewer_token(client: TestClient, seeded: None) -> str:
    """JWT for ``qa_viewer``, obtained through the real login route."""
    return _login(client, "qa_viewer", QA_PASSWORD)


# --- golden dataset --------------------------------------------------------------------


@pytest.fixture
def golden_project(allowed_project_root: Path) -> Iterator[Path]:
    """A temporary project directory holding the Golden Dataset (see ``GOLDEN_FILES``).

    It lives inside the allowed project root, so folder scans of it are permitted.
    """
    with tempfile.TemporaryDirectory(
        prefix="airsca_golden_", dir=allowed_project_root
    ) as directory:
        root = Path(directory)
        write_tree(root, GOLDEN_FILES)
        yield root
