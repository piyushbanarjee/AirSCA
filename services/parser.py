"""Deterministic ``requirements.txt`` ingestion.

The parser is the entry point of the scanning pipeline and the only place in the codebase
that defines :func:`canonical_name` (PEP 503 normalisation). It is intentionally
conservative: a line is reported as ``PINNED`` only when it carries a single ``==``
specifier naming one PEP 440 version. Everything else is ``UNRESOLVED``, ``SKIPPED`` or
``INVALID`` - a dependency whose version cannot be established offline is never assumed
safe.

Statuses
--------
``PINNED``
    Exactly one ``==`` clause, no wildcard, and the version parses as
    :class:`packaging.version.Version`. This is the only status the matcher looks at.
``UNRESOLVED``
    A real requirement whose installed version cannot be determined: a range, a compatible
    release, a wildcard pin, an arbitrary-equality pin or no specifier at all.
``SKIPPED``
    Not a version-bearing requirement: blank lines, comments, ``-r``/``-c`` includes,
    editable installs, VCS/URL/local-path requirements and pip global options.
``INVALID``
    ``packaging`` refused the line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Optional

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

__all__ = [
    "canonical_name",
    "strip_comment",
    "ParsedPackage",
    "ParseResult",
    "parse_requirements",
    "STATUS_PINNED",
    "STATUS_UNRESOLVED",
    "STATUS_SKIPPED",
    "STATUS_INVALID",
]

STATUS_PINNED = "PINNED"
STATUS_UNRESOLVED = "UNRESOLVED"
STATUS_SKIPPED = "SKIPPED"
STATUS_INVALID = "INVALID"

_CANONICAL_SEPARATORS = re.compile(r"[-_.]+")

#: ``#`` starts a comment only at the start of the line or after whitespace. This keeps
#: ``git+https://host/repo#egg=name`` intact, where ``#`` introduces a URL fragment.
_COMMENT = re.compile(r"(?:^|(?<=\s))#")

#: Inline per-requirement options that pip allows after a requirement and that carry no
#: version information. They are removed before the requirement itself is parsed.
_INLINE_OPTION = re.compile(
    r"(?:^|\s)--(?:hash|global-option|install-option|config-settings)(?:[=\s]\S+)?",
    re.IGNORECASE,
)

#: Requirement-file options that pull in other files or install from source trees.
_INCLUDE_OPTIONS = ("-r", "-c", "--requirement", "--constraint")
_EDITABLE_OPTIONS = ("-e", "--editable")

_VCS_SCHEMES = (
    "git+",
    "hg+",
    "bzr+",
    "svn+",
    "git:",
    "hg:",
    "bzr:",
    "svn:",
)
_URL_SCHEMES = ("http://", "https://", "file://", "ftp://")
_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tar.bz2", ".tgz", ".zip", ".egg")
_WINDOWS_PATH = re.compile(r"^[A-Za-z]:[\\/]")


def canonical_name(name: str) -> str:
    """Return the PEP 503 canonical form of a distribution name.

    ``Flask``, ``flask``, ``Flask_Login`` and ``flask.login`` all collapse onto a single
    comparable key. This is the only definition in the project; the matcher and the
    importer import it from here.
    """
    return _CANONICAL_SEPARATORS.sub("-", str(name).strip()).lower()


def strip_comment(line: str) -> tuple[str, Optional[str]]:
    """Split *line* into ``(requirement_text, comment)``.

    ``#`` is treated as a comment marker only at the start of the line or when preceded by
    whitespace, so URL fragments such as ``#egg=pkg`` survive.
    """
    match = _COMMENT.search(line)
    if match is None:
        return line, None
    return line[: match.start()], line[match.start() :]


@dataclass
class ParsedPackage:
    """One logical line of a manifest, classified."""

    raw_line: str
    line_no: int
    name: str
    norm_name: str
    version: Optional[str]
    specifier: str
    status: str
    reason: str
    markers: Optional[str] = None
    extras: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable view, used for entity attributes and API responses."""
        return {
            "raw_line": self.raw_line,
            "line_no": self.line_no,
            "name": self.name,
            "norm_name": self.norm_name,
            "version": self.version,
            "specifier": self.specifier,
            "status": self.status,
            "reason": self.reason,
            "markers": self.markers,
            "extras": list(self.extras),
        }


@dataclass
class ParseResult:
    """The outcome of parsing one manifest."""

    packages: list[ParsedPackage] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def by_status(self, status: str) -> list[ParsedPackage]:
        """Every parsed line with the given status, in manifest order."""
        return [pkg for pkg in self.packages if pkg.status == status]

    @property
    def pinned(self) -> list[ParsedPackage]:
        """The ``PINNED`` lines - the only input the matcher accepts."""
        return self.by_status(STATUS_PINNED)

    @property
    def unresolved(self) -> list[ParsedPackage]:
        """The ``UNRESOLVED`` lines - present, but explicitly not assessed."""
        return self.by_status(STATUS_UNRESOLVED)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable view of the whole result."""
        return {
            "packages": [pkg.to_dict() for pkg in self.packages],
            "counts": dict(self.counts),
            "warnings": list(self.warnings),
        }


def _logical_lines(content: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line_no, text)`` with backslash continuations joined.

    ``line_no`` is the 1-based number of the first physical line of the logical line.
    """
    buffer: list[str] = []
    start_no = 0
    for index, physical in enumerate(content.splitlines(), start=1):
        stripped = physical.rstrip()
        continued = stripped.endswith("\\")
        if continued:
            stripped = stripped[:-1]
        if not buffer:
            start_no = index
        buffer.append(stripped)
        if continued:
            continue
        yield start_no, " ".join(part.strip() for part in buffer).strip()
        buffer = []
    if buffer:
        yield start_no, " ".join(part.strip() for part in buffer).strip()


def _looks_like_url_or_path(text: str) -> Optional[str]:
    """Return a reason when *text* is a URL, VCS or local-path requirement."""
    lowered = text.lower()
    for scheme in _VCS_SCHEMES:
        if lowered.startswith(scheme):
            return f"version control requirement ('{scheme}') - no resolvable version"
    for scheme in _URL_SCHEMES:
        if lowered.startswith(scheme):
            return f"direct URL requirement ('{scheme}') - no resolvable version"
    if text in (".", "..") or lowered.startswith(("./", "../", ".\\", "..\\", "/", "~")):
        return "local path requirement - no resolvable version"
    if _WINDOWS_PATH.match(text):
        return "local path requirement - no resolvable version"
    if lowered.endswith(_ARCHIVE_SUFFIXES) and " " not in text:
        return "local archive requirement - no resolvable version"
    return None


def _option_reason(text: str) -> str:
    """Human-readable reason for a requirement-file option line."""
    token = text.split("=", 1)[0].split()[0]
    lowered = token.lower()
    if lowered in _INCLUDE_OPTIONS:
        return (
            f"'{token}' include - referenced file is not followed, its requirements were "
            "not assessed"
        )
    if lowered in _EDITABLE_OPTIONS:
        return f"'{token}' editable install - no resolvable version"
    if lowered.startswith("--hash"):
        return "hash-checking fragment without a requirement"
    return f"pip global option '{token}' - carries no requirement"


def _exact_pin_clause(clauses: list[Any]) -> Optional[Any]:
    """Return the one clause that identifies a single version, or ``None``.

    ``==V`` and ``===V`` qualify. Extra clauses are allowed only when the pinned version
    satisfies all of them (``==1.0,!=1.0.1``); two distinct pins never qualify.
    """
    pins = [clause for clause in clauses if clause.operator in ("==", "===")]
    if len(pins) != 1:
        return None
    pin = pins[0]
    others = [clause for clause in clauses if clause is not pin]
    if not others:
        return pin
    if "*" in pin.version:
        return pin  # reported as a wildcard pin by the caller
    try:
        pinned = Version(pin.version.strip())
    except InvalidVersion:
        return pin  # reported as an invalid version by the caller
    for clause in others:
        if not clause.contains(pinned, prereleases=True):
            return None
    return pin


def _classify_requirement(
    requirement: Requirement, raw_line: str, line_no: int, note: str
) -> ParsedPackage:
    """Turn a parsed :class:`Requirement` into a classified :class:`ParsedPackage`."""
    name = requirement.name
    specifier = str(requirement.specifier)
    markers = str(requirement.marker) if requirement.marker is not None else None
    extras = sorted(requirement.extras)
    base = ParsedPackage(
        raw_line=raw_line,
        line_no=line_no,
        name=name,
        norm_name=canonical_name(name),
        version=None,
        specifier=specifier,
        status=STATUS_UNRESOLVED,
        reason="",
        markers=markers,
        extras=extras,
    )

    if requirement.url:
        base.status = STATUS_SKIPPED
        base.reason = _join_reason(
            f"direct reference requirement ('{name} @ {requirement.url}') - "
            "no resolvable version",
            note,
        )
        return base

    clauses = list(requirement.specifier)
    if not clauses:
        base.reason = _join_reason(
            "no version specifier - the installed version cannot be determined offline",
            note,
        )
        return base

    exact = _exact_pin_clause(clauses)
    if exact is not None:
        version_text = exact.version.strip()
        if "*" in version_text:
            base.reason = _join_reason(
                f"wildcard pin '=={version_text}' does not identify a single version",
                note,
            )
            return base
        try:
            Version(version_text)
        except InvalidVersion:
            base.reason = _join_reason(
                f"pinned version '{version_text}' is not a valid PEP 440 version", note
            )
            return base
        base.status = STATUS_PINNED
        base.version = version_text
        base.reason = _join_reason(f"exact pin {exact.operator}{version_text}", note)
        return base

    operators = ", ".join(sorted({clause.operator for clause in clauses}))
    base.reason = _join_reason(
        f"version specifier '{specifier}' (operator{'s' if len(clauses) > 1 else ''} "
        f"{operators}) is not an exact pin",
        note,
    )
    return base


def _join_reason(reason: str, note: str) -> str:
    """Append an optional parser note to a reason string."""
    return f"{reason}; {note}" if note else reason


def parse_requirements(content: str, filename: str = "requirements.txt") -> ParseResult:
    """Parse the text of a ``requirements.txt`` manifest.

    Every logical line produces exactly one :class:`ParsedPackage`, so the result is a
    complete, auditable account of the manifest. ``counts`` carries
    ``{total, pinned, unresolved, skipped, invalid}`` and ``warnings`` carries operator-facing
    notes (unfollowed includes, duplicate requirements, invalid lines, unresolved totals).
    """
    packages: list[ParsedPackage] = []
    warnings: list[str] = []

    for line_no, logical in _logical_lines(content or ""):
        text, comment = strip_comment(logical)
        text = text.strip()
        raw_line = logical.strip()

        if not text:
            reason = "comment-only line" if comment else "blank line"
            packages.append(
                ParsedPackage(
                    raw_line=raw_line,
                    line_no=line_no,
                    name="",
                    norm_name="",
                    version=None,
                    specifier="",
                    status=STATUS_SKIPPED,
                    reason=reason,
                )
            )
            continue

        if text.startswith("-"):
            reason = _option_reason(text)
            packages.append(
                ParsedPackage(
                    raw_line=raw_line,
                    line_no=line_no,
                    name="",
                    norm_name="",
                    version=None,
                    specifier="",
                    status=STATUS_SKIPPED,
                    reason=reason,
                )
            )
            warnings.append(f"line {line_no}: {reason}")
            continue

        path_reason = _looks_like_url_or_path(text)
        if path_reason is not None:
            packages.append(
                ParsedPackage(
                    raw_line=raw_line,
                    line_no=line_no,
                    name="",
                    norm_name="",
                    version=None,
                    specifier="",
                    status=STATUS_SKIPPED,
                    reason=path_reason,
                )
            )
            warnings.append(f"line {line_no}: {path_reason}")
            continue

        cleaned = _INLINE_OPTION.sub(" ", text).strip()
        note = ""
        if cleaned != text:
            note = "inline pip options were ignored"
        if not cleaned:
            reason = "hash-checking fragment without a requirement"
            packages.append(
                ParsedPackage(
                    raw_line=raw_line,
                    line_no=line_no,
                    name="",
                    norm_name="",
                    version=None,
                    specifier="",
                    status=STATUS_SKIPPED,
                    reason=reason,
                )
            )
            warnings.append(f"line {line_no}: {reason}")
            continue

        try:
            requirement = Requirement(cleaned)
        except InvalidRequirement as exc:
            reason = f"not a valid requirement: {exc}"
            packages.append(
                ParsedPackage(
                    raw_line=raw_line,
                    line_no=line_no,
                    name="",
                    norm_name="",
                    version=None,
                    specifier="",
                    status=STATUS_INVALID,
                    reason=reason,
                )
            )
            warnings.append(f"line {line_no}: {reason}")
            continue

        parsed = _classify_requirement(requirement, raw_line, line_no, note)
        packages.append(parsed)
        if parsed.status == STATUS_SKIPPED:
            warnings.append(f"line {line_no}: {parsed.reason}")

    warnings.extend(_duplicate_warnings(packages))

    counts = {
        "total": len(packages),
        "pinned": sum(1 for pkg in packages if pkg.status == STATUS_PINNED),
        "unresolved": sum(1 for pkg in packages if pkg.status == STATUS_UNRESOLVED),
        "skipped": sum(1 for pkg in packages if pkg.status == STATUS_SKIPPED),
        "invalid": sum(1 for pkg in packages if pkg.status == STATUS_INVALID),
    }
    if counts["unresolved"]:
        warnings.append(
            f"{counts['unresolved']} requirement(s) in {filename} are UNRESOLVED and were "
            "NOT assessed - they are not reported as safe"
        )
    return ParseResult(packages=packages, counts=counts, warnings=warnings)


def _duplicate_warnings(packages: Iterable[ParsedPackage]) -> list[str]:
    """Warn when the same distribution is declared on more than one line."""
    seen: dict[str, list[int]] = {}
    for pkg in packages:
        if pkg.status in (STATUS_PINNED, STATUS_UNRESOLVED) and pkg.norm_name:
            seen.setdefault(pkg.norm_name, []).append(pkg.line_no)
    warnings: list[str] = []
    for norm_name, line_numbers in sorted(seen.items()):
        if len(line_numbers) > 1:
            joined = ", ".join(str(number) for number in line_numbers)
            warnings.append(
                f"'{norm_name}' is declared more than once (lines {joined}) - every "
                "declaration was assessed independently"
            )
    return warnings
