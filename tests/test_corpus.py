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
    "vuln_backref.js": (1, "backreference_in_loop"),
    "vuln_bounded_nest.txt": (1, "nested_bounded_quantifier"),
    "vuln_dotstar.js": (1, "dot_star_backtracking"),
    "vuln_nested.txt": (1, "nested_quantifier"),
    "vuln_prefix.ts": (3, "common_prefix_alternation"),
    "vuln_repeat_group.py": (5, "nested_quantifier"),
    "vuln_sequence.ts": [(3, "repeated_sequence_quantifier"), (3, "overlapping_quantifier")],
    "vuln_overlapping_quantifier.txt": [
        (1, "repeated_sequence_quantifier"),
        (1, "overlapping_quantifier"),
    ],
}

SAFE_FILES = (
    "safe_alternation.js",
    "safe_anchored.txt",
    "safe_backref.ts",
    "safe_bounded.py",
    "safe_bounded_pairs.txt",
    "safe_email.ts",
    "safe_prefix.js",
    "safe_sequences.js",
    "safe_false_positives.txt",
)

# Files whose growth the timing step proves.  Bounded nesting and the short
# ``(foo|foobar)+`` shape grow linearly, so they stay suspicious on purpose.
CONFIRMED: frozenset[str] = frozenset(VULNERABLE) - {
    "vuln_bounded_nest.txt",
    "vuln_prefix.ts",
    "vuln_overlapping_quantifier.txt",
}


def test_static_findings_match_the_corpus() -> None:
    report = scan_target(str(SAMPLES), only_static=True)
    actual = {(hit.file, hit.line, hit.reason) for hit in report.findings}
    expected: set[tuple[str, int, str]] = set()
    for name, value in VULNERABLE.items():
        if isinstance(value, list):
            for line, reason in value:
                expected.add((name, line, reason))
        else:
            line, reason = value
            expected.add((name, line, reason))
    assert actual == expected
    assert report.files_scanned == 18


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
        "backreference_in_loop": "high",
        "nested_bounded_quantifier": "medium",
        "dot_star_backtracking": "medium",
        "nested_quantifier": "high",
        "common_prefix_alternation": "high",
        "repeated_sequence_quantifier": "high",
        "overlapping_quantifier": "high",
    }


def test_growing_vulnerable_samples_are_confirmed() -> None:
    report = scan_target(str(SAMPLES))
    assert {hit.file for hit in report.confirmed} == CONFIRMED
    suspicious = {hit.file for hit in report.findings if hit.status == "suspicious"}
    assert suspicious == set(VULNERABLE) - CONFIRMED
    assert suspicious == {
        "vuln_bounded_nest.txt",
        "vuln_prefix.ts",
        "vuln_overlapping_quantifier.txt",
    }


def test_exit_code_is_zero_without_confirmed_findings(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert cli.main(["scan", str(SAMPLES), "--only-static"]) == 0
    output = capsys.readouterr().out
    assert "suspicious" in output
    assert "confirmed" not in output.splitlines()[0]


def test_exit_code_is_one_with_confirmed_findings(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["scan", str(SAMPLES)]) == 1
    assert "7 confirmed" in capsys.readouterr().out


def test_single_file_target(tmp_path: Path) -> None:
    target = SAMPLES / "vuln_nested.txt"
    report = scan_target(str(target), only_static=True)
    assert report.files_scanned == 1
    assert [(hit.file, hit.line) for hit in report.findings] == [("vuln_nested.txt", 1)]
