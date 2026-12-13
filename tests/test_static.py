"""Tests for the static rules."""

from __future__ import annotations

import pytest

from redos_hunt import static

CASES: list[tuple[str, list[str]]] = [
    # nested quantifier
    ("(a+)+", [static.NESTED_QUANTIFIER]),
    ("([a-z]+)*", [static.NESTED_QUANTIFIER]),
    (r"(\w+)+", [static.NESTED_QUANTIFIER]),
    ("(?:a*)*", [static.NESTED_QUANTIFIER]),
    ("(\\d+){2,}", [static.NESTED_QUANTIFIER]),
    # repeated sequence quantifier
    (r"^(\w+\s?)*$", [static.REPEATED_SEQUENCE_QUANTIFIER]),
    ("(a+b+)+", [static.REPEATED_SEQUENCE_QUANTIFIER]),
    ("(.*a)+", [static.REPEATED_SEQUENCE_QUANTIFIER, static.DOT_STAR_BACKTRACKING]),
    # overlapping alternation
    ("(a|aa)+", [static.OVERLAPPING_ALTERNATION]),
    ("(a|a)+", [static.OVERLAPPING_ALTERNATION]),
    (
        r"(?:\d+|[0-9]{2})+",
        [static.REPEATED_SEQUENCE_QUANTIFIER, static.OVERLAPPING_ALTERNATION],
    ),
    # dot star backtracking
    (r"^.*=.*$", [static.DOT_STAR_BACKTRACKING]),
    (r"^.*\.py$", [static.DOT_STAR_BACKTRACKING]),
    (r"^.+x$", [static.DOT_STAR_BACKTRACKING]),
    # safe shapes
    (r"^[a-z]+$", []),
    (r"^\d{1,5}$", []),
    (r"^(?:cat|dog)$", []),
    (r"^\d{4}-\d{2}-\d{2}$", []),
    (r"^[\w.+-]+@[\w-]+\.[a-z]{2,4}$", []),
    ("^.*$", []),
    (r"^(?:ab)+$", []),
    (r"^(?:ab|cd)+$", []),
    ("a{2,10}", []),
]


@pytest.mark.parametrize(("pattern", "expected"), CASES)
def test_reasons(pattern: str, expected: list[str]) -> None:
    assert [finding.reason for finding in static.analyze(pattern)] == expected


def test_finding_has_severity_and_message() -> None:
    (finding,) = static.analyze("(a+)+")
    assert finding.severity == "high"
    assert "unbounded" in finding.message


def test_dot_star_has_medium_severity() -> None:
    (finding,) = static.analyze(r"^.*=.*$")
    assert finding.severity == "medium"


def test_one_finding_per_reason() -> None:
    findings = static.analyze("^.*a.*b$")
    assert [finding.reason for finding in findings] == [static.DOT_STAR_BACKTRACKING]


def test_wide_class_alternation_overlaps() -> None:
    findings = static.analyze(r"([a-z]+|[a-z]+)+")
    assert static.OVERLAPPING_ALTERNATION in [item.reason for item in findings]


def test_different_classes_do_not_overlap() -> None:
    reasons = [item.reason for item in static.analyze(r"(?:\d+|word)+")]
    assert static.OVERLAPPING_ALTERNATION not in reasons


def test_negated_class_overlaps() -> None:
    findings = static.analyze(r"([^a]|b)+")
    assert static.OVERLAPPING_ALTERNATION in [item.reason for item in findings]


def test_empty_branch_overlaps() -> None:
    findings = static.analyze(r"(a|)+")
    assert static.OVERLAPPING_ALTERNATION in [item.reason for item in findings]


def test_backreference_counts_as_failure() -> None:
    findings = static.analyze(r"^.*\1$")
    assert static.DOT_STAR_BACKTRACKING in [item.reason for item in findings]


def test_unparsable_pattern_has_no_findings() -> None:
    assert static.analyze("(a") == []


def test_lookaround_body_is_visited() -> None:
    findings = static.analyze(r"(?=(a+)+)")
    assert static.NESTED_QUANTIFIER in [item.reason for item in findings]


def test_class_token_shapes() -> None:
    assert static.analyze(r"(\s|\d)+") == []
    # An uppercase shorthand matches almost anything, so it is treated as a wildcard.
    assert static.OVERLAPPING_ALTERNATION in [item.reason for item in static.analyze(r"(\W|\d)+")]
    assert static.OVERLAPPING_ALTERNATION in [item.reason for item in static.analyze(r"([a-c]|b)+")]
    assert static.OVERLAPPING_ALTERNATION in [
        item.reason for item in static.analyze(r"([a-zA-Z0-9]|[a-z])+")
    ]


def test_dot_star_before_group_shapes() -> None:
    assert static.DOT_STAR_BACKTRACKING in [item.reason for item in static.analyze(r"^.*a{2}$")]
    assert static.DOT_STAR_BACKTRACKING in [item.reason for item in static.analyze(r"^.*(?:ab|c)$")]
    assert static.analyze(r"^.*()$") == []


def test_dot_star_inside_group() -> None:
    findings = static.analyze(r"(^.*=.*$)")
    assert static.DOT_STAR_BACKTRACKING in [item.reason for item in findings]


def test_reason_metadata_is_complete() -> None:
    for reason in static.REASON_ORDER:
        assert reason in static.SEVERITY
        assert reason in static.WHY
