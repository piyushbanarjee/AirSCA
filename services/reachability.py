"""AST-based import reachability analysis.

Given the source tree of the project a manifest belongs to, this module answers one
question per vulnerable distribution: *does any scanned module import it directly?*
A vulnerable package that is declared in ``requirements.txt`` but never imported is a
"dead" dependency, and its findings are labelled unreachable so analysts can triage the
reachable ones first.

How it works
------------
* :func:`extract_imports` walks the project directory (stdlib ``os.walk``, symlinks are not
  followed out of the root, vendored/virtual-env/build directories are skipped) and parses
  every ``.py`` file with :mod:`ast`. It records ``import X``, ``import X.Y``,
  ``import X as Y``, ``from X import Y``, ``from X.Y import Z`` and ``from X import Y as Z``,
  normalised to the top-level module name (``import numpy as np`` -> ``numpy``,
  ``from requests.adapters import HTTPAdapter`` -> ``requests``). Relative imports
  (``from . import x``, ``from .mod import y``) are first-party and ignored. String-literal
  dynamic imports - ``importlib.import_module("x")``, ``import_module("x.y")`` and
  ``__import__("x")`` - are detected too.
* :func:`evaluate_reachability` maps each flagged *distribution* name to the import names
  it provides (a static table for the well-known mismatches such as ``PyYAML`` -> ``yaml``,
  then the locally installed ``importlib.metadata`` records, then the name itself) and marks
  the distribution reachable when any of them was imported.

Conservative choices (a false "unreachable" would hide risk, so ties go to reachable)
-------------------------------------------------------------------------------------
* Imports inside functions, under ``if TYPE_CHECKING:`` and inside ``try/except
  ImportError`` blocks all count as reachable.
* Comments, docstrings and ordinary string literals never count: they are not import
  nodes in the syntax tree.
* A file that fails to parse (syntax error, Python 2, bad encoding) is not dropped: its
  imports are recovered with a line-anchored regular expression and a warning is recorded.
  That fallback cannot tell code from docstring text, which can only make a package
  *more* reachable.
* A file larger than :data:`MAX_FILE_BYTES` is never AST-parsed and never skipped: it is
  streamed line by line (binary, decoded with ``errors="replace"``, at most
  ``_STREAM_CHUNK_BYTES`` per read) through the same regular expression, so memory stays
  bounded and its imports still count.
* The result is marked incomplete (``truncated`` / ``complete = False``, with the reason
  in ``incomplete_reasons`` and ``warnings``) when a file is unreadable, when a file is
  larger than :data:`MAX_FALLBACK_FILE_BYTES`, or when the walk exceeds
  :data:`MAX_FILES`, :data:`MAX_DIRS` or :data:`MAX_WALK_SECONDS`. Callers must then treat
  every package as reachable because the unseen files could hold the only import.
* Directory and file links that resolve outside the project are not followed (warning).

Known limitation
----------------
Direct-import analysis cannot see transitive usage. ``requests`` imports ``urllib3``
internally, so an application that only imports ``requests`` still executes ``urllib3``
code, yet ``urllib3`` is reported unreachable unless the application imports it itself.
Unreachable findings are therefore labelled and deprioritised, never removed; their reason
text says so explicitly (:data:`UNREACHABLE_REASON`).

Everything here is offline: the standard library plus the project's own PEP 503 helper
:func:`services.parser.canonical_name`. ``importlib.metadata`` only reads local metadata.
"""

from __future__ import annotations

import ast
import functools
import importlib.metadata
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Iterator, Optional

from services.parser import canonical_name

__all__ = [
    "MAX_FILES",
    "MAX_DIRS",
    "MAX_WALK_SECONDS",
    "MAX_FILE_BYTES",
    "MAX_FALLBACK_FILE_BYTES",
    "MAX_LOCATIONS_PER_MODULE",
    "SKIP_DIRS",
    "STATIC_IMPORT_MAP",
    "UNREACHABLE_REASON",
    "ProjectPathError",
    "ImportScanResult",
    "PackageReachability",
    "ReachabilityResult",
    "extract_imports",
    "import_names_for",
    "evaluate_reachability",
    "analyze_project",
]

#: Hard cap on the number of ``.py`` files examined in one project.
MAX_FILES = 20_000

#: Hard cap on the number of directories entered during one walk.
MAX_DIRS = 10_000

#: Wall-clock budget of one walk, in seconds (measured with ``time.monotonic``).
MAX_WALK_SECONDS = 30.0

#: Files larger than this are regex-scanned by streaming, not AST-parsed.
MAX_FILE_BYTES = 2 * 1024 * 1024

#: Files larger than this are not scanned at all and make the result incomplete.
MAX_FALLBACK_FILE_BYTES = 64 * 1024 * 1024

#: Largest piece of a line read at once while streaming an oversized file.
_STREAM_CHUNK_BYTES = 64 * 1024

#: How many example file paths are kept per imported top-level module.
MAX_LOCATIONS_PER_MODULE = 5

#: Directory names that never contain first-party code. Compared lowercased; any name
#: ending in ``.egg-info`` is skipped as well.
SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".venv",
        "venv",
        "env",
        ".env",
        "site-packages",
        "node_modules",
        ".git",
        "__pycache__",
        ".tox",
        ".nox",
        "build",
        "dist",
        ".mypy_cache",
        ".pytest_cache",
    }
)

UNREACHABLE_REASON = (
    "not directly imported by any scanned module (transitive use is not analyzed)"
)

#: Distribution (PEP 503 canonical name) -> import names, for the common cases where the
#: two differ. Dotted entries match that package or any of its submodules.
STATIC_IMPORT_MAP: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "pillow-simd": ("PIL",),
    "scikit-learn": ("sklearn",),
    "scikit-image": ("skimage",),
    "beautifulsoup4": ("bs4",),
    "python-dateutil": ("dateutil",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "opencv-contrib-python": ("cv2",),
    "opencv-contrib-python-headless": ("cv2",),
    "pyjwt": ("jwt",),
    "psycopg2-binary": ("psycopg2",),
    "protobuf": ("google.protobuf", "google"),
    "attrs": ("attr", "attrs"),
    "msgpack-python": ("msgpack",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pycrypto": ("Crypto",),
    "python-multipart": ("multipart", "python_multipart"),
    "pyzmq": ("zmq",),
    "pyopenssl": ("OpenSSL",),
    "mysqlclient": ("MySQLdb",),
    "python-magic": ("magic",),
    "python-jose": ("jose",),
    "pyserial": ("serial",),
    "dnspython": ("dns",),
    "google-api-python-client": ("googleapiclient",),
    "pywin32": ("win32api", "win32con", "win32com", "pywintypes"),
    "python-ldap": ("ldap",),
    "ruamel-yaml": ("ruamel",),
    "djangorestframework": ("rest_framework",),
    "django-cors-headers": ("corsheaders",),
    "websocket-client": ("websocket",),
    "python-socketio": ("socketio",),
    "python-engineio": ("engineio",),
    "pygobject": ("gi",),
    "pycairo": ("cairo",),
    "python-dotenv": ("dotenv",),
    "python-docx": ("docx",),
    "python-pptx": ("pptx",),
    "kafka-python": ("kafka",),
    "grpcio": ("grpc",),
    "setuptools": ("setuptools", "pkg_resources"),
    "faiss-cpu": ("faiss",),
    "tensorflow-gpu": ("tensorflow",),
    "opensearch-py": ("opensearchpy",),
    "typing-extensions": ("typing_extensions",),
}

_DOTTED_NAME = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$")
_REGEX_FROM = re.compile(
    r"^\s*from\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s+import\b", re.MULTILINE
)
_REGEX_IMPORT = re.compile(r"^\s*import\s+(.+)$", re.MULTILINE)

_PARSE_ERRORS: tuple[type[BaseException], ...] = (
    SyntaxError,
    ValueError,
    UnicodeDecodeError,
    RecursionError,
    MemoryError,
)


#: Seams for the tests; patching these leaves ``time.monotonic`` and ``open`` alone for
#: the rest of the process (TestClient, anyio and SQLAlchemy use them too).
_monotonic = time.monotonic


def _read_bytes(path: Path) -> bytes:
    """The whole content of *path* (files up to the AST size limit only)."""
    with open(path, "rb") as handle:
        return handle.read()


def _open_binary(path: Path) -> BinaryIO:
    """*path* opened for binary streaming."""
    return open(path, "rb")


class ProjectPathError(ValueError):
    """The project path does not exist or is not a directory."""


@dataclass
class ImportScanResult:
    """Everything :func:`extract_imports` learned about one project tree."""

    root: str = ""
    #: Top-level module names as written in the code (``numpy``, ``PIL``).
    modules: set[str] = field(default_factory=set)
    #: Full dotted names; ``from X import Y`` records both ``X`` and ``X.Y``.
    qualified: set[str] = field(default_factory=set)
    #: Lowercased top-level module -> sorted relative POSIX paths (at most
    #: :data:`MAX_LOCATIONS_PER_MODULE`).
    locations: dict[str, list[str]] = field(default_factory=dict)
    #: Lowercased top-level module -> number of files importing it.
    file_counts: dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0
    files_failed_parse: int = 0
    #: Oversized files whose imports were recovered by the streaming regex scan.
    files_regex_scanned: int = 0
    files_skipped: int = 0
    dirs_visited: int = 0
    warnings: list[str] = field(default_factory=list)
    #: ``True`` when the analysis is incomplete: a walk limit was hit, a file could not be
    #: read, or a file exceeded :data:`MAX_FALLBACK_FILE_BYTES`.
    truncated: bool = False
    #: Why the result is incomplete (each entry is also in ``warnings``).
    incomplete_reasons: list[str] = field(default_factory=list)

    def mark_incomplete(self, reason: str) -> None:
        """Record that some code was not examined, so the result cannot be trusted."""
        self.truncated = True
        self.incomplete_reasons.append(reason)
        self.warnings.append(reason)


@dataclass
class PackageReachability:
    """The verdict for one flagged distribution."""

    name: str
    canonical: str
    reachable: bool
    matched_import: Optional[str]
    reason: str
    candidates: tuple[str, ...]


@dataclass
class ReachabilityResult:
    """Per-distribution verdicts plus the package-level noise-reduction metric."""

    packages: dict[str, bool] = field(default_factory=dict)
    details: dict[str, PackageReachability] = field(default_factory=dict)
    total: int = 0
    reachable: int = 0
    unreachable: int = 0
    noise_reduction_percentage: float = 0.0
    files_scanned: int = 0
    files_failed_parse: int = 0
    files_regex_scanned: int = 0
    files_skipped: int = 0
    warnings: list[str] = field(default_factory=list)
    incomplete_reasons: list[str] = field(default_factory=list)
    complete: bool = True

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready representation (stored in ``scans.stats.reachability``)."""
        return {
            "packages": dict(self.packages),
            "details": {
                name: {
                    "reachable": detail.reachable,
                    "matched_import": detail.matched_import,
                    "reason": detail.reason,
                    "candidates": list(detail.candidates),
                }
                for name, detail in self.details.items()
            },
            "total": self.total,
            "reachable": self.reachable,
            "unreachable": self.unreachable,
            "noise_reduction_percentage": self.noise_reduction_percentage,
            "files_scanned": self.files_scanned,
            "files_failed_parse": self.files_failed_parse,
            "files_regex_scanned": self.files_regex_scanned,
            "files_skipped": self.files_skipped,
            "warnings": list(self.warnings),
            "incomplete_reasons": list(self.incomplete_reasons),
            "complete": self.complete,
        }


# --- import extraction -----------------------------------------------------------------


def _dynamic_import_target(node: ast.Call) -> Optional[str]:
    """The module named by ``importlib.import_module("x")`` / ``__import__("x")`` calls."""
    func = node.func
    is_dynamic = False
    if isinstance(func, ast.Name):
        is_dynamic = func.id in ("import_module", "__import__")
    elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        if func.attr == "import_module":
            is_dynamic = func.value.id == "importlib"
        elif func.attr == "__import__":
            is_dynamic = func.value.id in ("importlib", "builtins")
    if not is_dynamic or not node.args:
        return None
    first = node.args[0]
    if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
        return None
    target = first.value.strip()
    if not target or target.startswith(".") or not _DOTTED_NAME.match(target):
        return None
    return target


def _imports_from_tree(tree: ast.AST) -> set[str]:
    """Qualified module names imported anywhere in *tree* (absolute imports only)."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0 or node.module is None:
                continue
            names.add(node.module)
            for alias in node.names:
                if alias.name != "*":
                    names.add(f"{node.module}.{alias.name}")
        elif isinstance(node, ast.Call):
            target = _dynamic_import_target(node)
            if target is not None:
                names.add(target)
    return {name for name in names if name.split(".")[0] != "__future__"}


def _add_import_list(clause: str, names: set[str]) -> None:
    """Add the module names of an ``import a, b.c as d`` clause (text after ``import``)."""
    for part in clause.split(","):
        tokens = part.strip().strip("()").split()
        if not tokens:
            continue
        candidate = tokens[0].strip("()")
        if _DOTTED_NAME.match(candidate):
            names.add(candidate)


def _without_future(names: set[str]) -> set[str]:
    return {name for name in names if name.split(".")[0] != "__future__"}


def _regex_imports(text: str) -> set[str]:
    """Line-anchored fallback for files :mod:`ast` cannot parse."""
    names: set[str] = set()
    for match in _REGEX_FROM.finditer(text):
        names.add(match.group(1))
    for match in _REGEX_IMPORT.finditer(text):
        _add_import_list(match.group(1), names)
    return _without_future(names)


def _line_imports(line: str, names: set[str]) -> None:
    """Apply the fallback expressions to one line (or one chunk of a very long line)."""
    found = _REGEX_FROM.match(line)
    if found is not None:
        names.add(found.group(1))
        return
    found = _REGEX_IMPORT.match(line)
    if found is not None:
        _add_import_list(found.group(1), names)


def _stream_regex_imports(path: Path) -> set[str]:
    """The regex fallback over *path*, read line by line; never loads the whole file.

    A line longer than ``_STREAM_CHUNK_BYTES`` is read in pieces. A piece boundary can only
    add a spurious match, which makes a package more reachable (the safe direction).
    """
    names: set[str] = set()
    with _open_binary(path) as handle:
        while True:
            chunk = handle.readline(_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            _line_imports(chunk.decode("utf-8", "replace"), names)
    return _without_future(names)


def _is_link(path: str) -> bool:
    return os.path.islink(path) or os.path.isjunction(path)


def _within(path: str, root: str) -> bool:
    """``True`` when *path* is *root* or below it (case-insensitive where the OS is)."""
    candidate = os.path.normcase(path)
    base = os.path.normcase(root)
    if candidate == base:
        return True
    prefix = base if base.endswith(os.sep) else base + os.sep
    return candidate.startswith(prefix)


def _inside(path: Path, root: Path) -> bool:
    try:
        return _within(str(path.resolve()), str(root))
    except (OSError, RuntimeError, ValueError):
        return False


def _skip_dir(name: str) -> bool:
    lowered = name.lower()
    return lowered in SKIP_DIRS or lowered.endswith(".egg-info")


@dataclass(frozen=True)
class _Limits:
    """The limits of one :func:`extract_imports` call, resolved at call time."""

    max_files: int
    max_dirs: int
    max_walk_seconds: float
    max_file_bytes: int
    max_fallback_file_bytes: int
    deadline: float


def _over_time(result: ImportScanResult, limits: _Limits) -> bool:
    if _monotonic() <= limits.deadline:
        return False
    result.mark_incomplete(
        f"the walk exceeded {limits.max_walk_seconds:g} seconds "
        "(REACHABILITY_MAX_WALK_SECONDS); the analysis is incomplete"
    )
    return True


def _iter_python_files(
    root: Path, result: ImportScanResult, limits: _Limits
) -> Iterator[Path]:
    """Yield every ``.py`` file under *root*, deterministically, without leaving it.

    Stops early (and marks *result* incomplete) when the directory count or the time
    budget is exceeded.
    """
    visited: set[str] = set()
    root_text = str(root)
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        result.dirs_visited += 1
        if result.dirs_visited > limits.max_dirs:
            result.mark_incomplete(
                f"more than {limits.max_dirs} directories under the project "
                "(REACHABILITY_MAX_DIRS); the walk stopped early and the analysis is "
                "incomplete"
            )
            return
        if _over_time(result, limits):
            return
        try:
            real = os.path.realpath(dirpath)
        except (OSError, ValueError):
            real = dirpath
        if not _within(real, root_text):
            dirnames[:] = []
            result.warnings.append(
                f"{Path(dirpath).relative_to(root).as_posix()}: directory resolves outside "
                "the project and was not walked"
            )
            continue
        if real in visited:
            dirnames[:] = []
            continue
        visited.add(real)

        kept: list[str] = []
        for name in sorted(dirnames):
            if _skip_dir(name):
                continue
            full = os.path.join(dirpath, name)
            if _is_link(full) and not _inside(Path(full), root):
                result.files_skipped += 1
                result.warnings.append(
                    f"{Path(full).relative_to(root).as_posix()}: directory link points "
                    "outside the project and was not followed"
                )
                continue
            kept.append(name)
        dirnames[:] = kept

        for name in sorted(filenames):
            if not name.lower().endswith(".py"):
                continue
            full_path = Path(dirpath) / name
            if os.path.islink(full_path) and not _inside(full_path, root):
                result.files_skipped += 1
                result.warnings.append(
                    f"{full_path.relative_to(root).as_posix()}: file link points outside "
                    "the project and was skipped"
                )
                continue
            if _over_time(result, limits):
                return
            yield full_path


def _collect_file(
    path: Path, rel: str, result: ImportScanResult, limits: _Limits
) -> Optional[set[str]]:
    """Imports of one file, or ``None`` when it could not be examined (result incomplete)."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        result.mark_incomplete(
            f"{rel}: could not be read ({type(exc).__name__}); the analysis is incomplete"
        )
        return None
    if size > limits.max_fallback_file_bytes:
        result.mark_incomplete(
            f"{rel}: {size} bytes exceeds the {limits.max_fallback_file_bytes} byte "
            "REACHABILITY_MAX_FALLBACK_FILE_BYTES ceiling; not scanned, the analysis is "
            "incomplete"
        )
        return None
    if size > limits.max_file_bytes:
        try:
            names = _stream_regex_imports(path)
        except OSError as exc:
            result.mark_incomplete(
                f"{rel}: could not be read ({type(exc).__name__}); the analysis is incomplete"
            )
            return None
        result.files_scanned += 1
        result.files_regex_scanned += 1
        result.warnings.append(
            f"{rel}: {size} bytes exceeds the {limits.max_file_bytes} byte AST limit; "
            "imports were recovered with a streaming line-based scan"
        )
        return names
    try:
        data = _read_bytes(path)
    except OSError as exc:
        result.mark_incomplete(
            f"{rel}: could not be read ({type(exc).__name__}); the analysis is incomplete"
        )
        return None

    result.files_scanned += 1
    try:
        return _imports_from_tree(ast.parse(data, filename=rel))
    except _PARSE_ERRORS as exc:
        result.files_failed_parse += 1
        result.warnings.append(
            f"{rel}: could not be parsed ({type(exc).__name__}); imports were "
            "recovered with a line-based scan"
        )
        return _regex_imports(data.decode("utf-8", "replace"))


def extract_imports(
    project_dir: str | os.PathLike[str],
    *,
    max_files: Optional[int] = None,
    max_dirs: Optional[int] = None,
    max_walk_seconds: Optional[float] = None,
    max_file_bytes: Optional[int] = None,
    max_fallback_file_bytes: Optional[int] = None,
) -> ImportScanResult:
    """Parse every ``.py`` file below *project_dir* and collect its absolute imports.

    A limit left at ``None`` is read from the module constant at call time
    (:data:`MAX_FILES`, :data:`MAX_DIRS`, :data:`MAX_WALK_SECONDS`, :data:`MAX_FILE_BYTES`,
    :data:`MAX_FALLBACK_FILE_BYTES`). Raises :class:`ProjectPathError` when *project_dir*
    does not exist or is not a directory.
    """
    walk_seconds = MAX_WALK_SECONDS if max_walk_seconds is None else max_walk_seconds
    limits = _Limits(
        max_files=MAX_FILES if max_files is None else max_files,
        max_dirs=MAX_DIRS if max_dirs is None else max_dirs,
        max_walk_seconds=walk_seconds,
        max_file_bytes=MAX_FILE_BYTES if max_file_bytes is None else max_file_bytes,
        max_fallback_file_bytes=(
            MAX_FALLBACK_FILE_BYTES
            if max_fallback_file_bytes is None
            else max_fallback_file_bytes
        ),
        deadline=_monotonic() + walk_seconds,
    )
    try:
        root = Path(project_dir).resolve()
    except (OSError, RuntimeError) as exc:
        raise ProjectPathError(f"project path '{project_dir}' cannot be resolved: {exc}") from exc
    if not root.exists():
        raise ProjectPathError(f"project path '{project_dir}' does not exist")
    if not root.is_dir():
        raise ProjectPathError(f"project path '{project_dir}' is not a directory")

    result = ImportScanResult(root=str(root))
    all_locations: dict[str, set[str]] = {}
    seen = 0

    for path in _iter_python_files(root, result, limits):
        seen += 1
        if seen > limits.max_files:
            result.mark_incomplete(
                f"more than {limits.max_files} Python files under the project "
                "(REACHABILITY_MAX_FILES); the analysis stopped early and is incomplete"
            )
            break
        rel = path.relative_to(root).as_posix()
        names = _collect_file(path, rel, result, limits)
        if names is None:
            continue

        for name in names:
            result.qualified.add(name)
            top = name.split(".")[0]
            result.modules.add(top)
            all_locations.setdefault(top.lower(), set()).add(rel)

    for module, paths in all_locations.items():
        ordered = sorted(paths)
        result.locations[module] = ordered[:MAX_LOCATIONS_PER_MODULE]
        result.file_counts[module] = len(ordered)
    return result


# --- distribution -> import names ------------------------------------------------------


@functools.lru_cache(maxsize=1)
def _installed_import_names() -> dict[str, tuple[str, ...]]:
    """Canonical distribution name -> import names, from locally installed metadata."""
    try:
        mapping = importlib.metadata.packages_distributions()
    except Exception:  # noqa: BLE001 - metadata is a best-effort hint only
        return {}
    reverse: dict[str, set[str]] = {}
    for import_name, distributions in mapping.items():
        if not import_name.isidentifier():
            continue
        for distribution in distributions:
            reverse.setdefault(canonical_name(distribution), set()).add(import_name)
    return {name: tuple(sorted(values)) for name, values in reverse.items()}


def import_names_for(distribution: str) -> tuple[str, ...]:
    """Every import name *distribution* may provide, most specific first, de-duplicated."""
    canonical = canonical_name(distribution)
    ordered: list[str] = []
    for candidate in (
        *STATIC_IMPORT_MAP.get(canonical, ()),
        *_installed_import_names().get(canonical, ()),
        canonical.replace("-", "_"),
        distribution.strip().lower(),
    ):
        if candidate and candidate not in ordered:
            ordered.append(candidate)
    return tuple(ordered)


# --- evaluation ------------------------------------------------------------------------


def _match(
    candidates: tuple[str, ...],
    modules_by_lower: dict[str, str],
    qualified_lower: set[str],
) -> Optional[str]:
    for candidate in candidates:
        lowered = candidate.lower()
        if "." not in lowered:
            if lowered in modules_by_lower:
                return modules_by_lower[lowered]
            continue
        prefix = lowered + "."
        if any(name == lowered or name.startswith(prefix) for name in qualified_lower):
            return candidate
    return None


def _reachable_reason(matched: str, scan: Optional[ImportScanResult]) -> str:
    if scan is None:
        return f"imported as {matched}"
    top = matched.split(".")[0].lower()
    paths = scan.locations.get(top) or []
    if not paths:
        return f"imported as {matched}"
    extra = scan.file_counts.get(top, len(paths)) - 1
    suffix = f" (+{extra} more file(s))" if extra > 0 else ""
    return f"imported as {matched} in {paths[0]}{suffix}"


def evaluate_reachability(
    flagged_dependencies: Iterable[str],
    extracted_imports: set[str] | ImportScanResult,
) -> ReachabilityResult:
    """Cross-reference flagged distributions against the imports found in the code.

    Flagged names are de-duplicated by PEP 503 canonical name (the first spelling is kept
    as the key). ``noise_reduction_percentage = (total - reachable) / total * 100``,
    rounded to two decimals, and ``0.0`` when nothing was flagged.
    """
    scan: Optional[ImportScanResult]
    if isinstance(extracted_imports, ImportScanResult):
        scan = extracted_imports
        qualified = set(scan.qualified)
        modules = set(scan.modules) | {name.split(".")[0] for name in qualified}
    else:
        scan = None
        qualified = {str(name) for name in extracted_imports if str(name).strip()}
        modules = {name.split(".")[0] for name in qualified}

    modules_by_lower: dict[str, str] = {}
    for module in sorted(modules):
        modules_by_lower.setdefault(module.lower(), module)
    qualified_lower = {name.lower() for name in qualified} | set(modules_by_lower)

    result = ReachabilityResult()
    seen: set[str] = set()
    for raw in flagged_dependencies:
        name = str(raw).strip()
        if not name:
            continue
        canonical = canonical_name(name)
        if canonical in seen:
            continue
        seen.add(canonical)

        candidates = import_names_for(name)
        matched = _match(candidates, modules_by_lower, qualified_lower)
        reachable = matched is not None
        reason = (
            _reachable_reason(matched, scan) if matched is not None else UNREACHABLE_REASON
        )
        result.packages[name] = reachable
        result.details[name] = PackageReachability(
            name=name,
            canonical=canonical,
            reachable=reachable,
            matched_import=matched,
            reason=reason,
            candidates=candidates,
        )

    result.total = len(result.packages)
    result.reachable = sum(1 for value in result.packages.values() if value)
    result.unreachable = result.total - result.reachable
    result.noise_reduction_percentage = (
        round((result.total - result.reachable) / result.total * 100, 2)
        if result.total
        else 0.0
    )
    if scan is not None:
        result.files_scanned = scan.files_scanned
        result.files_failed_parse = scan.files_failed_parse
        result.files_regex_scanned = scan.files_regex_scanned
        result.files_skipped = scan.files_skipped
        result.warnings = list(scan.warnings)
        result.incomplete_reasons = list(scan.incomplete_reasons)
        result.complete = not scan.truncated
    return result


def analyze_project(
    project_dir: str | os.PathLike[str],
    flagged_dependencies: Iterable[str],
    *,
    max_files: Optional[int] = None,
    max_dirs: Optional[int] = None,
    max_walk_seconds: Optional[float] = None,
    max_file_bytes: Optional[int] = None,
    max_fallback_file_bytes: Optional[int] = None,
) -> ReachabilityResult:
    """:func:`extract_imports` followed by :func:`evaluate_reachability`."""
    scan = extract_imports(
        project_dir,
        max_files=max_files,
        max_dirs=max_dirs,
        max_walk_seconds=max_walk_seconds,
        max_file_bytes=max_file_bytes,
        max_fallback_file_bytes=max_fallback_file_bytes,
    )
    return evaluate_reachability(flagged_dependencies, scan)
