#!/usr/bin/env bash
# =============================================================================
#  AirSCA - one-command launch (POSIX shells)
#
#  Creates .venv when absent, installs the pinned dependencies, copies
#  .env.example to .env when absent (the DATABASE_URL in it is already
#  correct), initialises the PostgreSQL schema, then serves the application on
#  http://127.0.0.1:8000/.
# =============================================================================
set -euo pipefail

fail() { printf '\n[AirSCA] STARTUP FAILED: %s\n[AirSCA] The server was NOT started.\n' "$1" >&2; exit 1; }

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd)"
ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)" || fail "could not resolve the project root"
cd -- "${ROOT}" || fail "could not enter ${ROOT}"

printf '[AirSCA] project root: %s\n' "${ROOT}"

# ---- locate a Python interpreter --------------------------------------------
BASEPY=""
for candidate in python3 python; do
  if command -v "${candidate}" >/dev/null 2>&1; then BASEPY="${candidate}"; break; fi
done
[ -n "${BASEPY}" ] || fail "no Python interpreter found on PATH (tried python3 and python)"
printf '[AirSCA] interpreter: %s\n' "${BASEPY}"

# ---- virtual environment ----------------------------------------------------
if [ -x "${ROOT}/.venv/bin/python" ]; then
  printf '[AirSCA] reusing the virtual environment in %s/.venv\n' "${ROOT}"
else
  printf '[AirSCA] creating the virtual environment in %s/.venv\n' "${ROOT}"
  "${BASEPY}" -m venv "${ROOT}/.venv" || fail "python -m venv failed"
fi

VPY="${ROOT}/.venv/bin/python"
[ -x "${VPY}" ] || fail "${VPY} is missing after venv creation"
# shellcheck disable=SC1091
. "${ROOT}/.venv/bin/activate" || fail "could not activate the virtual environment"

# ---- dependencies -----------------------------------------------------------
if [ -d "${ROOT}/wheelhouse" ]; then
  printf '[AirSCA] installing offline dependencies from %s/wheelhouse\n' "${ROOT}"
  "${VPY}" -m pip install --disable-pip-version-check --no-index --find-links="${ROOT}/wheelhouse" -r "${ROOT}/requirements.txt" \
    || fail "offline pip install failed"
else
  printf '[AirSCA] installing dependencies from %s/requirements.txt\n' "${ROOT}"
  "${VPY}" -m pip install --disable-pip-version-check -r "${ROOT}/requirements.txt" \
    || fail "pip install failed"
fi

# ---- environment file -------------------------------------------------------
if [ -f "${ROOT}/.env" ]; then
  printf '[AirSCA] using the existing .env\n'
else
  [ -f "${ROOT}/.env.example" ] || fail "neither .env nor .env.example exists"
  printf '[AirSCA] copying .env.example to .env\n'
  cp -- "${ROOT}/.env.example" "${ROOT}/.env" || fail "could not copy .env.example to .env"
fi

# ---- schema and seed data ---------------------------------------------------
export PYTHONPATH="${ROOT}"
printf '[AirSCA] initialising the database schema\n'
"${VPY}" "${ROOT}/scripts/init_db.py" || fail "scripts/init_db.py failed"

# ---- serve ------------------------------------------------------------------
printf '[AirSCA] starting uvicorn on http://127.0.0.1:8000/  (Ctrl+C to stop)\n'
exec "${VPY}" -m uvicorn api.main:app --host 127.0.0.1 --port 8000
