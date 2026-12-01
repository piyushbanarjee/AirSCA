"""Pure report building for the command-line scanner: JSON, SARIF 2.1.0 and a text table.

Nothing here touches the database or the network. Input is the parsed manifest, the matches
and the deduplicated vulnerability groups; output is plain dictionaries / strings. Lists are
sorted so identical input gives identical output (apart from ``generated_at`` and
``catalog.age_days``).
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from packaging.version import InvalidVersion, Version

from services.dedupe import VulnGroup
from services.matcher import MatchResult
from services.parser import ParseResult

__all__ = [
    "TOOL_NAME",
    "TOOL_VERSION",
    "FAIL_ON_CHOICES",
    "ManifestResult",
    "build_report",
    "decide_exit_code",
    "to_sarif",
    "to_table",
]

TOOL_NAME = "AirSCA"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")
_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
FAIL_ON_CHOICES = ("none", "any", "low", "medium", "high", "critical")
_THRESHOLD_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "UNKNOWN": "warning",
    "LOW": "note",
    "NONE": "note",
}


@dataclass
class ManifestResult:
    """Everything the scanner learned about one manifest."""

    path: str
    data: bytes
    encoding: str
    parsed: ParseResult
    matches: dict[str, list[MatchResult]]
    groups: list[VulnGroup]
    warnings: list[str] = field(default_factory=list)
    #: Directory used to build SARIF artifact URIs; ``None`` for stdin.
    base_dir: Optional[Path] = None


def _meets_threshold(severity: str, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    if fail_on == "any":
        return True
    if severity == "UNKNOWN":
        return True  # an unscored advisory must not pass a gate silently
    return _RANK.get(severity, 0) >= _THRESHOLD_RANK[fail_on]


def _sorted_versions(values: set[str]) -> list[str]:
    def key(text: str) -> tuple[int, Any, str]:
        try:
            return (0, Version(text), text)
        except InvalidVersion:
            return (1, Version("0"), text)

    return sorted(values, key=key)


def _manifest_entry(result: ManifestResult) -> dict[str, Any]:
    first_line: dict[tuple[str, str], int] = {}
    for package in result.parsed.packages:
        if package.version:
            first_line.setdefault((package.norm_name, package.version), package.line_no)

    vulnerabilities: list[dict[str, Any]] = []
    for group in result.groups:
        advisory_ids = set(group.advisory_ids)
        affected: list[dict[str, Any]] = []
        for norm_name in sorted(result.matches):
            by_version: dict[str, list[MatchResult]] = {}
            for match in result.matches[norm_name]:
                if match.advisory_id in advisory_ids:
                    by_version.setdefault(match.matched_version, []).append(match)
            for version in _sorted_versions(set(by_version)):
                members = sorted(by_version[version], key=lambda m: m.osv_id)
                fixed: set[str] = set()
                for member in members:
                    fixed.update(member.fixed_versions)
                affected.append(
                    {
                        "package": norm_name,
                        "version": version,
                        "source": result.path,
                        "line": first_line.get((norm_name, version)),
                        "advisories": [m.osv_id for m in members],
                        "fixed_versions": _sorted_versions(fixed),
                        "explanation": members[0].explanation,
                    }
                )
        vulnerabilities.append(
            {
                "id": group.canonical_key,
                "aliases": list(group.aliases),
                "severity": group.severity_label,
                "cvss_score": group.cvss_score,
                "cvss_vector": group.cvss_vector,
                "summary": group.summary,
                "affected": affected,
            }
        )

    packages = [
        {
            "name": p.name,
            "norm_name": p.norm_name,
            "version": p.version,
            "status": p.status,
            "reason": p.reason,
            "source": result.path,
            "line": p.line_no,
            "markers": p.markers,
            "extras": list(p.extras),
        }
        for p in result.parsed.packages
        if p.name
    ]
    return {
        "path": result.path,
        "sha256": hashlib.sha256(result.data).hexdigest(),
        "encoding": result.encoding,
        "counts": dict(result.parsed.counts),
        "warnings": list(result.warnings),
        "packages": packages,
        "vulnerabilities": vulnerabilities,
    }


def decide_exit_code(report: dict[str, Any]) -> int:
    """0 when the gate passes, 1 when it fails (exit 2 / 3 are decided by the caller)."""
    fail_on = report["fail_on"]
    for manifest in report["manifests"]:
        for vuln in manifest["vulnerabilities"]:
            if _meets_threshold(vuln["severity"], fail_on):
                return 1
    if report["fail_on_unresolved"]:
        summary = report["summary"]
        if summary["unresolved"] or summary["invalid"]:
            return 1
    return 0


def build_report(
    results: list[ManifestResult],
    *,
    catalog: dict[str, Any],
    fail_on: str = "any",
    fail_on_unresolved: bool = False,
    generated_at: Optional[str] = None,
) -> dict[str, Any]:
    """Assemble the ``schema_version: 1`` JSON report."""
    manifests = [_manifest_entry(result) for result in results]
    severity = {name: 0 for name in SEVERITY_ORDER}
    totals = {"lines": 0, "pinned": 0, "unresolved": 0, "skipped": 0, "invalid": 0}
    vulnerable_packages = 0
    vulnerabilities = 0
    findings = 0
    hits = 0
    for result, entry in zip(results, manifests):
        counts = entry["counts"]
        totals["lines"] += int(counts.get("total", 0))
        for key in ("pinned", "unresolved", "skipped", "invalid"):
            totals[key] += int(counts.get(key, 0))
        vulnerable_packages += len(result.matches)
        for vuln in entry["vulnerabilities"]:
            vulnerabilities += 1
            severity[vuln["severity"]] = severity.get(vuln["severity"], 0) + 1
            findings += len(vuln["affected"])
            if _meets_threshold(vuln["severity"], fail_on):
                hits += 1
    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "generated_at": generated_at
        or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "catalog": catalog,
        "fail_on": fail_on,
        "fail_on_unresolved": fail_on_unresolved,
        "exit_code": 0,
        "summary": {
            "manifests": len(manifests),
            **totals,
            "vulnerable_packages": vulnerable_packages,
            "vulnerabilities": vulnerabilities,
            "findings": findings,
            "severity": severity,
            "threshold_hits": hits,
        },
        "manifests": manifests,
    }
    report["exit_code"] = decide_exit_code(report)
    return report


def _uri_for(result_path: str, base_dir: Optional[Path]) -> tuple[str, Optional[str]]:
    """Return ``(uri, uriBaseId)`` for a SARIF artifact location."""
    if result_path == "<stdin>":
        return "stdin", None
    target = (base_dir / result_path) if base_dir else Path(result_path)
    try:
        relative = os.path.relpath(target, Path.cwd())
    except ValueError:  # different drive on Windows
        return Path(target).resolve().as_uri(), None
    return Path(relative).as_posix(), "%SRCROOT%"


def to_sarif(report: dict[str, Any], results: list[ManifestResult]) -> dict[str, Any]:
    """Render *report* as one SARIF 2.1.0 run."""
    base_dirs = {result.path: result.base_dir for result in results}
    rules: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for manifest in report["manifests"]:
        for vuln in manifest["vulnerabilities"]:
            fixed_all = sorted({v for a in vuln["affected"] for v in a["fixed_versions"]})
            if vuln["id"] not in rules:
                summary = vuln["summary"] or vuln["id"]
                help_text = "Aliases: " + (", ".join(vuln["aliases"]) or "none")
                if fixed_all:
                    help_text += f". Upgrade to {fixed_all[0]} or later."
                properties: dict[str, Any] = {
                    "tags": ["security", "vulnerability", vuln["severity"].lower()],
                    "aliases": list(vuln["aliases"]),
                }
                if vuln["cvss_score"] is not None:
                    properties["security-severity"] = f"{vuln['cvss_score']:.1f}"
                rules[vuln["id"]] = {
                    "id": vuln["id"],
                    "name": vuln["id"],
                    "shortDescription": {"text": summary[:200]},
                    "fullDescription": {"text": summary},
                    "help": {"text": help_text},
                    "properties": properties,
                }
            for entry in vuln["affected"]:
                uri, base_id = _uri_for(entry["source"], base_dirs.get(entry["source"]))
                location: dict[str, Any] = {"uri": uri}
                if base_id:
                    location["uriBaseId"] = base_id
                message = f"{entry['package']} {entry['version']} is affected by {vuln['id']}"
                if entry["fixed_versions"]:
                    message += f"; fixed in {entry['fixed_versions'][0]}"
                fingerprint = hashlib.sha256(
                    f"{entry['package']}|{entry['version']}|{vuln['id']}".encode()
                ).hexdigest()
                sarif_results.append(
                    {
                        "ruleId": vuln["id"],
                        "level": _SARIF_LEVEL.get(vuln["severity"], "warning"),
                        "message": {"text": message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": location,
                                    "region": {"startLine": entry["line"] or 1},
                                }
                            }
                        ],
                        "partialFingerprints": {"airsca/v1": fingerprint},
                    }
                )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": report["tool"]["version"],
                        "rules": [rules[key] for key in sorted(rules)],
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {"executionSuccessful": True, "exitCode": report["exit_code"]}
                ],
            }
        ],
    }


def to_table(report: dict[str, Any]) -> str:
    """Plain-ASCII summary for a terminal."""
    catalog = report["catalog"]
    lines = [
        f"AirSCA {report['tool']['version']} - catalog: {catalog.get('mode')}, "
        f"ecosystems: {', '.join(catalog.get('ecosystems') or ['all'])}, "
        f"age: {catalog.get('age_days')} days"
    ]
    rows: list[tuple[str, str, str, str, str, str]] = []
    for manifest in report["manifests"]:
        for vuln in manifest["vulnerabilities"]:
            score = "-" if vuln["cvss_score"] is None else f"{vuln['cvss_score']:.1f}"
            for entry in vuln["affected"]:
                fixed = entry["fixed_versions"][0] if entry["fixed_versions"] else "-"
                rows.append(
                    (
                        vuln["severity"],
                        score,
                        vuln["id"],
                        f"{entry['package']}=={entry['version']}",
                        fixed,
                        ",".join(vuln["aliases"][:3]),
                    )
                )
    header = ("SEVERITY", "CVSS", "ID", "PACKAGE", "FIXED", "ALIASES")
    if rows:
        widths = [max(len(header[i]), *(len(r[i]) for r in rows)) for i in range(6)]
        for row in (header, *rows):
            lines.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())
    else:
        lines.append("No known vulnerabilities in the pinned requirements.")

    for manifest in report["manifests"]:
        for package in manifest["packages"]:
            if package["status"] in ("UNRESOLVED", "INVALID"):
                lines.append(
                    f"{package['status']}: {manifest['path']}:{package['line']} "
                    f"{package['name']} - {package['reason']}"
                )
    summary = report["summary"]
    lines.append(
        f"{summary['vulnerabilities']} vulnerabilities in {summary['vulnerable_packages']} "
        f"packages ({summary['pinned']} pinned, {summary['unresolved']} unresolved, "
        f"{summary['invalid']} invalid)."
    )
    if report["exit_code"]:
        lines.append(
            f"FAIL: {summary['threshold_hits']} vulnerabilities at or above "
            f"'{report['fail_on']}' (exit 1)."
            if summary["threshold_hits"]
            else "FAIL: unresolved or invalid requirements present (exit 1)."
        )
    else:
        lines.append("PASS (exit 0).")
    return "\n".join(lines) + "\n"
