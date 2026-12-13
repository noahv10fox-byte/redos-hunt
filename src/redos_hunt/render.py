"""Text and JSON output.  Both are stable and contain no raw Python errors."""

from __future__ import annotations

import json
from typing import Final

from . import __version__
from .discover import ScanReport

SCHEMA_VERSION: Final = 1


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
        },
        "skipped": [{"file": item.file, "reason": item.reason} for item in report.skipped],
        "findings": findings,
    }


def render_json(report: ScanReport) -> str:
    """Stable JSON with sorted-free fixed key order and a final newline."""
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"


def render_text(report: ScanReport) -> str:
    """Human-readable report, one block per finding plus a summary."""
    lines: list[str] = []
    for item in report.skipped:
        lines.append(f"skip: {item.file} ({item.reason})")
    for hit in report.findings:
        lines.append(f"{hit.file}:{hit.line}: {hit.status} [{hit.severity}] {hit.reason}")
        lines.append(f"    pattern: {hit.pattern}")
        lines.append(f"    why: {hit.message}")
        if hit.timing is not None:
            lines.append(f"    timing: {hit.timing.message}")
        lines.append("")
    if report.findings:
        confirmed = len(report.confirmed)
        suspicious = len(report.findings) - confirmed
        lines.append(
            f"{report.files_scanned} files scanned, "
            f"{len(report.findings)} findings, {confirmed} confirmed, {suspicious} suspicious"
        )
    elif report.files_scanned:
        lines.append(f"{report.files_scanned} files scanned, no findings")
    else:
        lines.append("no files scanned")
    return "\n".join(lines).rstrip() + "\n"
