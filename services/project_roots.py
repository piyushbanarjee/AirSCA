"""Allowed project roots for folder (reachability) scans.

``POST /api/scans`` may read a directory on this machine through ``project_path``. That is
only permitted below one of the roots configured in ``REACHABILITY_ALLOWED_ROOTS``
(default ``./projects`` inside the AirSCA folder). This module holds the pure path logic
shared by the scans router, ``GET /api/projects``, the application lifespan and
``scripts/init_db.py``. It has no FastAPI dependency.

Rules
-----
* A network or device path (anything starting with two slashes or backslashes:
  ``\\\\server\\share``, ``//server``, ``\\\\?\\UNC\\``, ``\\\\?\\C:\\``, ``\\\\.\\``) is
  outside every root by definition and is recognised from the string alone, so it is never
  resolved, stat'ed or opened (no SMB round-trip).
* Otherwise the candidate is made absolute (relative values join the AirSCA project root,
  never the working directory) and resolved with ``Path.resolve(strict=False)``, which
  follows symlinks and junctions. Containment is a ``normcase`` prefix test of the
  resolved candidate against each resolved root, so a junction inside a root that points
  outside resolves outside and is refused.
* Containment is decided before any existence check, so a refused path reveals nothing
  about what exists on the server.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence

from core.config import PROJECT_ROOT, Settings
from services.reachability import SKIP_DIRS

__all__ = [
    "OUTSIDE_ROOTS_DETAIL",
    "MAX_PROJECT_PATH_CHARS",
    "MAX_LISTED_PROJECTS",
    "DROP_ZONE",
    "DROP_ZONE_README",
    "AllowedRoot",
    "is_network_or_device_path",
    "resolve_candidate",
    "resolve_allowed_roots",
    "is_within",
    "containing_root",
    "ensure_project_roots",
    "list_projects",
]

logger = logging.getLogger("airsca")

#: The one message every out-of-root ``project_path`` receives (HTTP 403).
OUTSIDE_ROOTS_DETAIL = "project_path is outside the allowed project roots"

MAX_PROJECT_PATH_CHARS = 1024
MAX_LISTED_PROJECTS = 500

#: The default drop zone, created by ``scripts/init_db.py`` and at startup.
DROP_ZONE: Path = PROJECT_ROOT / "projects"

DROP_ZONE_README = """# AirSCA project drop zone

Put (or clone) a project folder here to scan it with import reachability. Each project
needs a `requirements.txt` at its top level; its `.py` files decide which vulnerable
packages are actually imported.

* The Scan page lists the immediate sub-folders of every allowed root.
* `project_path` must sit under a root in `REACHABILITY_ALLOWED_ROOTS` (`.env`), either a
  JSON list or a `;`-separated list. Relative roots resolve against the AirSCA folder.
* UNC/network paths (`\\\\server\\share`) are always refused.
* A path outside every root is answered with HTTP 403 and the attempt is audited.
* The walk limits come from the `REACHABILITY_MAX_*` keys (files, directories, seconds,
  AST size limit, streaming ceiling). Hitting one marks the analysis incomplete, and every
  finding is then treated as reachable.
"""


@dataclass(frozen=True)
class AllowedRoot:
    """One configured root: its text, its resolved path (``None`` if unusable), existence."""

    configured: str
    path: Optional[Path]
    exists: bool


def is_network_or_device_path(raw: str) -> bool:
    """``True`` for UNC, ``//host`` and Win32 device/namespace prefixes (string test only)."""
    return len(raw) >= 2 and raw[0] in "\\/" and raw[1] in "\\/"


def resolve_candidate(raw: str) -> Path:
    """*raw* as an absolute, resolved path (relative values join the project root)."""
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    return candidate.resolve(strict=False)


def resolve_allowed_roots(configured: Sequence[str]) -> list[AllowedRoot]:
    """Resolve the configured roots. Network/device or unresolvable entries get ``path=None``."""
    roots: list[AllowedRoot] = []
    for entry in configured:
        if is_network_or_device_path(entry):
            logger.warning(
                "REACHABILITY_ALLOWED_ROOTS entry %r is a network/device path and is ignored",
                entry,
            )
            roots.append(AllowedRoot(configured=entry, path=None, exists=False))
            continue
        try:
            path = Path(entry).expanduser()
            if not path.is_absolute():
                path = PROJECT_ROOT / path
            path = path.resolve(strict=False)
            exists = path.is_dir()
        except (OSError, RuntimeError, ValueError) as exc:
            logger.warning("REACHABILITY_ALLOWED_ROOTS entry %r is unusable: %s", entry, exc)
            roots.append(AllowedRoot(configured=entry, path=None, exists=False))
            continue
        roots.append(AllowedRoot(configured=entry, path=path, exists=exists))
    return roots


def is_within(path: Path, root: Path) -> bool:
    """``True`` when *path* is *root* or below it (case-insensitive where the OS is)."""
    candidate = os.path.normcase(str(path))
    base = os.path.normcase(str(root))
    if candidate == base:
        return True
    prefix = base if base.endswith(os.sep) else base + os.sep
    return candidate.startswith(prefix)


def containing_root(path: Path, roots: Sequence[AllowedRoot]) -> Optional[Path]:
    """The first usable root that contains *path*, or ``None``."""
    for root in roots:
        if root.path is not None and is_within(path, root.path):
            return root.path
    return None


def _same_path(a: str | Path, b: str | Path) -> bool:
    return os.path.normcase(os.path.normpath(str(a))) == os.path.normcase(
        os.path.normpath(str(b))
    )


def ensure_project_roots(settings: Settings) -> list[str]:
    """Create the default drop zone when it is configured; report the other roots. Never raises.

    Returns one human-readable line per configured root.
    """
    lines: list[str] = []
    configured = list(settings.REACHABILITY_ALLOWED_ROOTS)
    if not configured:
        lines.append("REACHABILITY_ALLOWED_ROOTS is empty; folder scans are disabled")
        logger.warning(lines[-1])
        return lines
    for entry in configured:
        if is_network_or_device_path(entry):
            lines.append(f"{entry} (ignored: network/device path)")
            logger.warning("allowed root %s ignored: network/device path", entry)
            continue
        try:
            if _same_path(entry, DROP_ZONE):
                existed = DROP_ZONE.is_dir()
                DROP_ZONE.mkdir(parents=True, exist_ok=True)
                readme = DROP_ZONE / "README.md"
                if not readme.exists():
                    readme.write_text(DROP_ZONE_README, encoding="utf-8")
                lines.append(f"{DROP_ZONE} ({'exists' if existed else 'created'})")
                continue
            if Path(entry).is_dir():
                lines.append(f"{entry} (exists)")
            else:
                lines.append(f"{entry} (missing)")
                logger.warning("allowed project root %s does not exist", entry)
        except OSError as exc:
            lines.append(f"{entry} (error: {type(exc).__name__}: {exc})")
            logger.warning("allowed project root %s could not be prepared: %s", entry, exc)
    return lines


def list_projects(
    roots: Sequence[AllowedRoot], cap: int = MAX_LISTED_PROJECTS
) -> tuple[list[dict[str, Any]], bool]:
    """Immediate sub-directories of every existing root, sorted by name, at most *cap*.

    Hidden entries, :data:`services.reachability.SKIP_DIRS` names, ``*.egg-info``, links
    and junctions are left out. Returns ``(projects, truncated)``.
    """
    projects: list[dict[str, Any]] = []
    for root in roots:
        if root.path is None or not root.exists:
            continue
        try:
            with os.scandir(root.path) as iterator:
                entries = sorted(iterator, key=lambda item: item.name.lower())
        except OSError as exc:
            logger.warning("cannot list allowed project root %s: %s", root.path, exc)
            continue
        for entry in entries:
            name = entry.name
            lowered = name.lower()
            if name.startswith(".") or lowered in SKIP_DIRS or lowered.endswith(".egg-info"):
                continue
            try:
                if entry.is_symlink() or entry.is_junction():
                    continue
                if not entry.is_dir(follow_symlinks=False):
                    continue
                has_requirements = (Path(entry.path) / "requirements.txt").is_file()
            except OSError:
                continue
            if len(projects) >= cap:
                return projects, True
            projects.append(
                {
                    "name": name,
                    "path": str(Path(entry.path)),
                    "root": str(root.path),
                    "has_requirements": has_requirements,
                }
            )
    return projects, False
