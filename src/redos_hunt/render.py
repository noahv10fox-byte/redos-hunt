"""Text, JSON and SARIF output.  All are stable and contain no raw Python errors."""

from __future__ import annotations

import json
from typing import Final

from . import __version__, static
from .discover import ScanReport

SCHEMA_VERSION: Final = 1
SARIF_SCHEMA: Final = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION: Final = "2.1.0"
REPOSITORY_URL: Final = "https://github.com/noahv10fox-byte/redos-hunt"
SARIF_LEVEL: Final[dict[str, str]] = {"high": "error", "medium": "warning", "low": "note"}


def report_to_dict(report: ScanReport) -> dict[str, object]:
    """Build the stable JSON object for a report."""
    findings: list[dict[str, object]] = []
    for hit in report.findings:
        timing: dict[str, object] | None = None
        if hit.timing is not None:
            timing = {
                "status": hit.timing.status,
                "message": hit.timing.message,
                "samples": [
                    {"length": length, "seconds": round(seconds, 6)}
                    for length, seconds in hit.timing.samples
                ],
            }
        findings.append(
            {
                "file": hit.file,
                "line": hit.line,
                "pattern": hit.pattern,
                "reason": hit.reason,
                "severity": hit.severity,
                "status": hit.status,
                "message": hit.message,
                "timing": timing,
                "fix_hint": hit.fix_hint,
            }
        )
    suspicious = sum(1 for hit in report.findings if hit.status == "suspicious")
    confirmed = sum(1 for hit in report.findings if hit.status == "confirmed")
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "redos-hunt",
        "version": __version__,
        "root": report.root,
        "only_static": report.only_static,
        "files_scanned": report.files_scanned,
        "summary": {
            "total": len(findings),
            "suspicious": suspicious,
            "confirmed": confirmed,
            "skipped": len(report.skipped),
        },
        "skipped": [
            {
                "file": item.file,
                "line": item.line,
                "reason": item.reason,
                "pattern": item.pattern,
            }
            for item in report.skipped
        ],
        "findings": findings,
    }


def render_json(report: ScanReport) -> str:
    """Stable JSON with a fixed key order and a final newline."""
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"


def report_to_sarif(report: ScanReport) -> dict[str, object]:
    """Build a SARIF 2.1.0 log with one rule per reason and one result per finding."""
    rules: list[dict[str, object]] = []
    rule_index: dict[str, int] = {}
    for reason in static.REASON_ORDER:
        rule_index[reason] = len(rules)
        rules.append(
            {
                "id": reason,
                "name": reason,
                "shortDescription": {"text": static.WHY[reason]},
                "fullDescription": {"text": static.WHY[reason]},
                "helpUri": f"{REPOSITORY_URL}#patterns-it-finds",
                "defaultConfiguration": {"level": SARIF_LEVEL[static.SEVERITY[reason]]},
                "properties": {"severity": static.SEVERITY[reason]},
            }
        )
    results: list[dict[str, object]] = []
    for hit in report.findings:
        results.append(
            {
                "ruleId": hit.reason,
                "ruleIndex": rule_index[hit.reason],
                "level": SARIF_LEVEL[hit.severity],
                "message": {"text": f"{hit.message} Pattern: {hit.pattern}. Status: {hit.status}."},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": hit.file,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": hit.line},
                        }
                    }
                ],
                "properties": {
                    "pattern": hit.pattern,
                    "severity": hit.severity,
                    "status": hit.status,
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "redos-hunt",
                        "informationUri": REPOSITORY_URL,
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif(report: ScanReport) -> str:
    """SARIF 2.1.0 log for GitHub Code Scanning."""
    return json.dumps(report_to_sarif(report), indent=2, ensure_ascii=False) + "\n"


def _skip_label(item_file: str, line: int | None, reason: str) -> str:
    where = f"{item_file}:{line}" if line is not None else item_file
    return f"skip: {where} ({reason})"


def _summary_line(report: ScanReport) -> str:
    skipped = f", {len(report.skipped)} skipped"
    if report.findings:
        confirmed = len(report.confirmed)
        suspicious = len(report.findings) - confirmed
        return (
            f"{report.files_scanned} files scanned, "
            f"{len(report.findings)} findings, {confirmed} confirmed, "
            f"{suspicious} suspicious{skipped}"
        )
    if report.files_scanned:
        return f"{report.files_scanned} files scanned, no findings{skipped}"
    return f"no files scanned{skipped}"


def render_text(report: ScanReport, show_fix_hint: bool = False) -> str:
    """Human-readable report: skips, one block per finding, then a summary."""
    lines: list[str] = []
    for item in report.skipped:
        lines.append(_skip_label(item.file, item.line, item.reason))
    for hit in report.findings:
        lines.append(f"{hit.file}:{hit.line}: {hit.status} [{hit.severity}] {hit.reason}")
        lines.append(f"    pattern: {hit.pattern}")
        lines.append(f"    why: {hit.message}")
        if hit.timing is not None:
            lines.append(f"    timing: {hit.timing.message}")
        if show_fix_hint and hit.fix_hint:
            lines.append(f"    fix: {hit.fix_hint}")
        lines.append("")
    lines.append(_summary_line(report))
    return "\n".join(lines).rstrip() + "\n"
