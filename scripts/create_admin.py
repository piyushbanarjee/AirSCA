"""Create the initial AirSCA administrator account interactively.

Run this script once after ``setup.sh`` / ``setup.bat`` has initialised the
database schema.  It prompts for a username and password on the terminal (the
password is never echoed) and creates a user with the ``admin`` role.

Usage::

    python scripts/create_admin.py

The script is idempotent in the sense that it refuses to overwrite an existing
username; use the Administration panel in the web UI to change passwords after
the account is created.
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

# Allow execution from the project root or from the scripts/ subdirectory.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from sqlalchemy import select  # noqa: E402

from core.security import hash_password  # noqa: E402
from db.models import User  # noqa: E402
from db.session import check_database, session_scope  # noqa: E402

# Minimum password length enforced at creation time.
MIN_PASSWORD_LENGTH = 8


def _prompt_username() -> str:
    """Prompt until a non-empty, valid username is entered."""
    while True:
        raw = input("Admin username: ").strip()
        if not raw:
            print("  Username cannot be empty.")
            continue
        if len(raw) > 150:
            print("  Username is too long (max 150 characters).")
            continue
        if any(c in raw for c in (" ", "\t", "\n")):
            print("  Username must not contain spaces or newlines.")
            continue
        return raw


def _prompt_password() -> str:
    """Prompt for a password twice; re-prompt if they do not match or are too short."""
    while True:
        pw = getpass.getpass("Password (hidden): ")
        if len(pw) < MIN_PASSWORD_LENGTH:
            print(f"  Password must be at least {MIN_PASSWORD_LENGTH} characters.")
            continue
        confirm = getpass.getpass("Confirm password: ")
        if pw != confirm:
            print("  Passwords do not match. Try again.")
            continue
        return pw


def main() -> int:
    print("AirSCA — create initial administrator account")
    print("=" * 48)

    # Verify the database is reachable before prompting for credentials.
    probe = check_database()
    if not probe["ok"]:
        print("", file=sys.stderr)
        print("ERROR: cannot reach the database.", file=sys.stderr)
        print(f"  url   : {probe['url']}", file=sys.stderr)
        print(f"  cause : {probe['error']}", file=sys.stderr)
        print(
            "  hint  : run 'python scripts/init_db.py' first, or check that "
            "the DATABASE_URL in .env is correct.",
            file=sys.stderr,
        )
        return 2

    print(f"Database: {probe['version']}")
    print()

    try:
        username = _prompt_username()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return 1

    # Check whether this username already exists before asking for a password.
    with session_scope() as session:
        existing = session.scalars(
            select(User).where(User.username == username)
        ).first()
        if existing is not None:
            print(
                f"\nERROR: user '{username}' already exists (role={existing.role}).\n"
                "  Use the Administration panel to change the password.",
                file=sys.stderr,
            )
            return 3

    try:
        password = _prompt_password()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return 1

    try:
        with session_scope() as session:
            session.add(
                User(
                    username=username,
                    password_hash=hash_password(password),
                    role="admin",
                )
            )
        print()
        print(f"  Admin user '{username}' created successfully.")
        print()
        print("  Start the server with:")
        print("    bash scripts/run.sh       # Linux / macOS")
        print("    scripts\\run.bat           # Windows")
        print()
        print("  Then sign in at http://127.0.0.1:8000/")
    except Exception as exc:  # noqa: BLE001
        print(f"\nERROR: could not create user: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

