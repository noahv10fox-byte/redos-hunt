"""End-to-end checks against the hand-written corpus."""

from __future__ import annotations

from pathlib import Path

import pytest

from redos_hunt import cli
from redos_hunt.discover import scan_target

SAMPLES = Path(__file__).resolve().parent / "samples"

# file -> (line, reason)
VULNERABLE: dict[str, tuple[int, str]] = {
    "vuln_alternation.py": (5, "overlapping_alternation"),
    "vuln_dotstar.js": (1, "dot_star_backtracking"),
    "vuln_nested.txt": (1, "nested_quantifier"),
    "vuln_sequence.ts": (3, "repeated_sequence_quantifier"),
}

SAFE_FILES = (
    "safe_anchored.txt",
    "safe_bounded.py",
    "safe_alternation.js",
    "safe_email.ts",
)


def test_static_findings_match_the_corpus() -> None:
    report = scan_target(str(SAMPLES), only_static=True)
    actual = {(hit.file, hit.line, hit.reason) for hit in report.findings}
    expected = {(name, line, reason) for name, (line, reason) in VULNERABLE.items()}
    assert actual == expected
    assert report.files_scanned == 8


def test_static_findings_are_suspicious_only() -> None:
    report = scan_target(str(SAMPLES), only_static=True)
    assert {hit.status for hit in report.findings} == {"suspicious"}
    assert all(hit.timing is None for hit in report.findings)


def test_safe_samples_have_no_findings() -> None:
    report = scan_target(str(SAMPLES), only_static=True)
    assert [hit.file for hit in report.findings if hit.file in SAFE_FILES] == []


def test_severity_per_reason() -> None:
    report = scan_target(str(SAMPLES), only_static=True)
    severities = {hit.reason: hit.severity for hit in report.findings}
    assert severities == {
        "overlapping_alternation": "high",
        "dot_star_backtracking": "medium",
        "nested_quantifier": "high",
        "repeated_sequence_quantifier": "high",
    }


def test_every_vulnerable_sample_is_confirmed() -> None:
    report = scan_target(str(SAMPLES))
    confirmed = {hit.file for hit in report.confirmed}
    assert confirmed == set(VULNERABLE)
    assert all(hit.status == "confirmed" for hit in report.findings)


def test_exit_code_is_zero_without_confirmed_findings(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(["scan", str(SAMPLES), "--only-static"]) == 0
    output = capsys.readouterr().out
    assert "suspicious" in output
    assert "confirmed" not in output.splitlines()[0]


def test_exit_code_is_one_with_confirmed_findings(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", str(SAMPLES)]) == 1
    assert "4 confirmed" in capsys.readouterr().out


def test_single_file_target(tmp_path: Path) -> None:
    target = SAMPLES / "vuln_nested.txt"
    report = scan_target(str(target), only_static=True)
    assert report.files_scanned == 1
    assert [(hit.file, hit.line) for hit in report.findings] == [("vuln_nested.txt", 1)]
