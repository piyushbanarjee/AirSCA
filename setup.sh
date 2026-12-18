#!/usr/bin/env bash
# =============================================================================
#  AirSCA - First-Run Setup Script (POSIX/bash)
#
#  Run this once after a clean Git clone to:
#    1. Generate a secure 64-character JWT_SECRET
#    2. Create .env from .env.example (if .env does not already exist)
#    3. Inject the generated JWT_SECRET into the new .env
#    4. Initialise the database schema (tables only, no admin user)
#
#  After this script completes, create your admin account with:
#    python scripts/create_admin.py
# =============================================================================
set -euo pipefail

fail() { printf '\n[AirSCA setup] ERROR: %s\n' "$1" >&2; exit 1; }
info() { printf '[AirSCA setup] %s\n' "$1"; }

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd)"
ROOT="$(cd -- "${SCRIPT_DIR}" && pwd)" || fail "could not resolve the project root"
cd -- "${ROOT}" || fail "could not enter ${ROOT}"

info "Project root: ${ROOT}"

# ---- locate a Python interpreter --------------------------------------------
BASEPY=""
for candidate in python3 python; do
  if command -v "${candidate}" >/dev/null 2>&1; then BASEPY="${candidate}"; break; fi
done
[ -n "${BASEPY}" ] || fail "no Python interpreter found on PATH (tried python3 and python)"
info "Python interpreter: ${BASEPY}"

# ---- virtual environment ----------------------------------------------------
if [ -x "${ROOT}/.venv/bin/python" ]; then
  info "Reusing the virtual environment in ${ROOT}/.venv"
else
  info "Creating the virtual environment in ${ROOT}/.venv"
  "${BASEPY}" -m venv "${ROOT}/.venv" || fail "python -m venv failed"
fi

VPY="${ROOT}/.venv/bin/python"
[ -x "${VPY}" ] || fail "${VPY} is missing after venv creation"
# shellcheck disable=SC1091
. "${ROOT}/.venv/bin/activate" || fail "could not activate the virtual environment"

# ---- dependencies -----------------------------------------------------------
if [ -d "${ROOT}/wheelhouse" ]; then
  info "Installing offline dependencies from wheelhouse/"
  "${VPY}" -m pip install --disable-pip-version-check --no-index --find-links="${ROOT}/wheelhouse" -q -r "${ROOT}/requirements.txt" \
    || fail "offline pip install failed"
else
  info "Installing dependencies from requirements.txt"
  "${VPY}" -m pip install --disable-pip-version-check -q -r "${ROOT}/requirements.txt" \
    || fail "pip install failed"
fi

# ---- generate JWT_SECRET ----------------------------------------------------
info "Generating a secure 64-character JWT_SECRET"
JWT_SECRET=$("${VPY}" -c "import secrets; print(secrets.token_hex(32))")
[ ${#JWT_SECRET} -ge 64 ] || fail "JWT_SECRET generation failed (got ${#JWT_SECRET} chars)"
info "JWT_SECRET generated (${#JWT_SECRET} hex characters)"

# ---- create .env from .env.example ------------------------------------------
if [ -f "${ROOT}/.env" ]; then
  info "Using the existing .env (JWT_SECRET will NOT be overwritten)"
else
  [ -f "${ROOT}/.env.example" ] || fail "neither .env nor .env.example exists"
  info "Copying .env.example → .env"
  cp -- "${ROOT}/.env.example" "${ROOT}/.env" || fail "could not copy .env.example to .env"

  # Inject the freshly generated secret, replacing the placeholder line
  if command -v sed >/dev/null 2>&1; then
    sed -i "s|^JWT_SECRET=.*|JWT_SECRET=${JWT_SECRET}|" "${ROOT}/.env" \
      || fail "sed could not update JWT_SECRET in .env"
    info "JWT_SECRET written to .env"
  else
    fail "sed is not available; set JWT_SECRET manually in .env: ${JWT_SECRET}"
  fi
fi

# ---- initialise the database schema ----------------------------------------
export PYTHONPATH="${ROOT}"
info "Initialising the database schema (no admin user created)"
"${VPY}" "${ROOT}/scripts/init_db.py" || fail "scripts/init_db.py failed"

echo ""
echo "  ┌────────────────────────────────────────────────────────────────┐"
echo "  │  Setup complete!                                                │"
echo "  │                                                                 │"
echo "  │  Next step — create your admin account:                        │"
echo "  │    python scripts/create_admin.py                              │"
echo "  │                                                                 │"
echo "  │  Then start the server:                                         │"
echo "  │    bash scripts/run.sh                                          │"
echo "  └────────────────────────────────────────────────────────────────┘"
echo ""

