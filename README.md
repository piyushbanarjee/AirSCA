# AirSCA

**Offline software composition analysis for Python dependencies.**

AirSCA checks exact versions in a `requirements.txt` manifest against a local advisory catalogue. Review findings in the browser, explore the links between packages and grouped vulnerabilities, or run the CLI to produce JSON or SARIF for a build check.

[Quick start](#quick-start) · [Deployment & shipping](#deployment--shipping) · [Command-line scanner](#command-line-scanner) · [Configuration](#configuration) · [Scope and limits](#scope-and-limits)

![AirSCA risk graph showing the project, declared packages and grouped vulnerabilities from an example scan](docs/images/risk-graph.png)

*Example scan. The graph shows associations from the submitted manifest and recorded matches.*

## What you can do

| Workflow | AirSCA capability |
| --- | --- |
| Assess a manifest | Upload or paste Python requirements. Review exact pins, unresolved declarations and parser warnings. |
| Review findings | Inspect matched versions, available fixes and individual advisory records. Related advisory IDs are grouped through aliases. |
| Explore a scan | Follow associations from the project to declared packages and their vulnerability groups. |
| Add local context | Inspect imports in an approved Python source folder or request an optional advisory explanation through local Ollama. Both leave the underlying match unchanged. |
| Maintain the catalogue | Import local OSV and NVD ZIP archives and inspect freshness and import outcomes. PyPI is the default matching scope. |
| Export results | Download JSON, download a multi-page PDF report with visualizations (using local Edge/Chrome), open a standalone print view, or save standalone HTML. The CLI supports terminal, JSON and SARIF output. |

## Quick start

Use Python 3.14 and PostgreSQL 16 or newer. Prepare a local PostgreSQL database and a role with permission to initialise and use its schema. Ollama is optional. For a disconnected host, transfer the Python dependencies and advisory archives through your approved process before setup.

Run the first-time setup script from the project root (or set up `.venv` manually):

```powershell
.\setup.bat
.\.venv\Scripts\python.exe scripts\create_admin.py
.\scripts\run.bat
```

On Linux/macOS, use `bash setup.sh`, `.venv/bin/python scripts/create_admin.py`, and `bash scripts/run.sh`. Both `setup` and `run` scripts automatically install offline from `wheelhouse/` (`--no-index --find-links`) when that directory is present, generate a random 64-character `JWT_SECRET` in `.env`, and initialise the schema.

If you prefer manual setup instead of the scripts:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
.\.venv\Scripts\python.exe scripts\init_db.py
.\.venv\Scripts\python.exe scripts\create_admin.py
.\.venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

If you already have a configured `.env`, keep it and set a unique `JWT_SECRET` before deployment.

1. Obtain the [OSV PyPI archive](https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip) on a connected machine. Place the ZIP in `datasets/` under a recognisable name, such as `PyPI-all.zip`.
2. Open <http://127.0.0.1:8000/> and sign in with the administrator account you created.
3. Open **Database**, select the staged ZIP and import it. Check the import status and catalogue age.
4. Open **Scan**, upload the [OWASP PyGoat requirements example](examples/owasp-pygoat-requirements.txt), then review **Dependencies**, **Findings** or the **Risk Graph**. Other source-attributed system examples and their scope notes are in [examples/](examples/README.md). Results depend on the locally imported catalogue.

![AirSCA scan form showing file upload, pasted requirements and the four parser classifications](docs/images/manifest-scan.png)

The API reference is available locally at `/api/docs`. Viewers can read results. Analysts can also scan and request enrichment. Administrators can also import archives and read audit records.

## Deployment & shipping

### Air-gapped sneakernet bundle

Build a checksummed transfer ZIP (source + optional offline Python wheels + optional `datasets/*.zip`) on a connected machine:

```powershell
.\.venv\Scripts\python.exe scripts\build_release.py --include-wheels --include-datasets
```

This writes `dist/airsca-1.0.0-offline.zip` and `dist/airsca-1.0.0-offline.zip.sha256`. On the disconnected target host, verify the checksum, unzip, ensure PostgreSQL 16+ is running, and run `setup.bat` (or `bash setup.sh`).

### Docker / Compose

Build and run AirSCA alongside PostgreSQL 16 (`db` sits on an `internal: true` Docker network with no internet route; `app` binds only to `127.0.0.1:8000`):

```powershell
$env:JWT_SECRET = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
docker compose up -d --build
docker compose exec app python scripts/create_admin.py
```

For an air-gapped Docker host, build and export the image on a connected machine with `docker save airsca:1.0.0 | gzip > airsca-1.0.0.tar.gz`, then load it offline with `docker load -i airsca-1.0.0.tar.gz`. Note that server-side PDF export (`POST /api/scans/{id}/report.pdf`) requires local Edge or Chrome; in minimal containers without a browser, use **Open Print View** or **Download HTML** in the Reports view.

## Command-line scanner

The CLI uses the local PostgreSQL catalogue directly. It accepts a manifest file, a directory containing `requirements.txt`, or `-` for standard input.

```powershell
.\.venv\Scripts\python.exe scripts/airsca_scan.py examples/owasp-pygoat-requirements.txt
.\.venv\Scripts\python.exe scripts/airsca_scan.py --format json -o report.json examples/open-webui-backend-sample.txt
.\.venv\Scripts\python.exe scripts/airsca_scan.py --format sarif -o report.sarif examples/owasp-pygoat-requirements.txt
```

Use `--fail-on-unresolved` to include unresolved or invalid declarations in a build gate. Exit codes are `0` when no configured gate fires, `1` when a gate fires, `2` for usage or input errors and `3` for environment or catalogue failures.

## Configuration

| Setting | Purpose |
| --- | --- |
| `DATABASE_URL` | Local PostgreSQL connection using the `postgresql+psycopg` dialect. |
| `JWT_SECRET` | Secret used to sign authentication tokens. |
| `MATCH_ECOSYSTEMS` | Advisory ecosystems eligible for matching. Defaults to `PyPI`. |
| `OFFLINE_MODE` | Enables the application-level Python socket guard for the web process. |
| `REACHABILITY_ALLOWED_ROOTS` | Server-side directories eligible for optional Python import inspection. |
| `OLLAMA_URL`, `OLLAMA_MODEL` | Optional local service and model. The source default model is `llama3.2:3b` (`ollama pull llama3.2` registers `llama3.2:latest`). |
| `OLLAMA_TIMEOUT_SECONDS`, `OLLAMA_NUM_CTX`, `OLLAMA_NUM_PREDICT`, `OLLAMA_KEEP_ALIVE` | Model call timeout (`120.0 s` default for cold loads), context window (`2560`), output cap (`384`), and keep-alive (`15m`). |

The complete list is in [the environment template](.env.example). Keep credentials and signing secrets in local configuration.

## Scope and limits

- AirSCA assesses exact Python pins it can parse. Broad constraints remain unresolved. The scanner does not resolve an installed environment or discover transitive dependencies.
- Results depend on the scope, coverage and age of the imported catalogue. Archive digests record provenance. Publisher authenticity requires separate verification, and an import can leave earlier batches committed after a later failure.
- Source inspection reports package import evidence. It does not establish function-level reachability or remove findings. The graph shows scan associations and does not represent resolved dependency paths.
- The Offline Guard restricts selected Python socket operations. Enforce network isolation separately at the host or network layer.

## Development and evaluation

The browser UI is standalone HTML, CSS and JavaScript with bundled D3. FastAPI coordinates the assessment services, and SQLAlchemy with psycopg connects to PostgreSQL.

| Path | Contents |
| --- | --- |
| [`api/`](api/) | Web API, routing and request validation |
| [`services/`](services/) | Parsing, matching, grouping, catalogue import, reporting and enrichment |
| [`db/`](db/) | Database models and session configuration |
| [`scripts/`](scripts/) | Setup, CLI and benchmark entry points |
| [`tests/`](tests/) | Automated tests |

Install `requirements-dev.txt` to run pytest. Use an isolated PostgreSQL database for database-backed tests. The [archived benchmark report](metrics_report.md) describes evaluation on a seeded OSV-derived sample. Its results measure agreement on that sample.
