"""Tests for the static rules."""

from __future__ import annotations

import pytest

from redos_hunt import static

CASES: list[tuple[str, list[str]]] = [
    # nested quantifier
    ("(a+)+", [static.NESTED_QUANTIFIER]),
    ("([a-z]+)*", [static.NESTED_QUANTIFIER, static.OVERLAPPING_QUANTIFIER]),
    (r"(\w+)+", [static.NESTED_QUANTIFIER, static.OVERLAPPING_QUANTIFIER]),
    ("(?:a*)*", [static.NESTED_QUANTIFIER]),
    ("(\\d+){2,}", [static.NESTED_QUANTIFIER, static.OVERLAPPING_QUANTIFIER]),
    # overlapping quantifier (self-overlap / subset overlap)
    (r"(\d+|\w+)+", [static.REPEATED_SEQUENCE_QUANTIFIER, static.OVERLAPPING_QUANTIFIER]),
    # repeated sequence quantifier
    (r"^(\w+\s?)*$", [static.REPEATED_SEQUENCE_QUANTIFIER, static.OVERLAPPING_QUANTIFIER]),
    ("(a+b+)+", [static.REPEATED_SEQUENCE_QUANTIFIER]),
    ("(.*a)+", [static.REPEATED_SEQUENCE_QUANTIFIER, static.DOT_STAR_BACKTRACKING]),
    # nested bounded quantifier
    (r"(a{0,5}){0,5}", [static.NESTED_BOUNDED_QUANTIFIER]),
    (r"(?:a{1,5})+", [static.NESTED_BOUNDED_QUANTIFIER]),
    # common prefix alternation
    (r"(foo|foobar)+", [static.COMMON_PREFIX_ALTERNATION]),
    (r"(?:get|getValue)+", [static.COMMON_PREFIX_ALTERNATION]),
    # backreference inside a loop
    (r"(\w+)\1+", [static.BACKREFERENCE_IN_LOOP]),
    (r"(a\1)+", [static.BACKREFERENCE_IN_LOOP]),
    # overlapping alternation
    ("(a|aa)+", [static.OVERLAPPING_ALTERNATION]),
    ("(a|a)+", [static.OVERLAPPING_ALTERNATION]),
    (
        r"(?:\d+|[0-9]{2})+",
        [
            static.REPEATED_SEQUENCE_QUANTIFIER,
            static.NESTED_BOUNDED_QUANTIFIER,
            static.OVERLAPPING_ALTERNATION,
            static.OVERLAPPING_QUANTIFIER,
        ],
    ),
    # dot star backtracking
    (r"^.*=.*$", [static.DOT_STAR_BACKTRACKING]),
    # safe shapes
    (r"^[a-z]+$", []),
    (r"^\d{1,5}$", []),
    (r"^(?:cat|dog)$", []),
    (r"^\d{4}-\d{2}-\d{2}$", []),
    (r"^[\w.+-]+@[\w-]+\.[a-z]{2,4}$", []),
    ("^.*$", []),
    (r"^.*\.py$", []),
    (r"^.+x$", []),
    (r"^(?:ab)+$", []),
    (r"^(?:ab|cd)+$", []),
    (r"^(?:ab)+$", []),
    ("a{2,10}", []),
    # safe counterparts of the new rules
    (r"^a{0,5}b{0,5}$", []),
    (r"^(a+)(b+)$", []),
    (r"^(?:foobar|foo)$", []),
    (r"^(\w+)\1$", []),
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


def test_bounded_nesting_has_medium_severity() -> None:
    (finding,) = static.analyze(r"(a{0,5}){0,5}")
    assert finding.severity == "medium"
    assert "bounded" in finding.message


def test_common_prefix_beats_generic_overlap() -> None:
    reasons = [item.reason for item in static.analyze(r"(foo|foobar)+")]
    assert reasons == [static.COMMON_PREFIX_ALTERNATION]


def test_single_character_prefix_stays_generic() -> None:
    reasons = [item.reason for item in static.analyze(r"(a|aa)+")]
    assert reasons == [static.OVERLAPPING_ALTERNATION]


@pytest.mark.parametrize(
    ("pattern", "construct"),
    [
        (r"(?<=a)b", "lookbehind"),
        (r"(?<!a)b", "lookbehind"),
        (r"\p{L}+", "unicode property"),
        (r"(?i)abc", "inline flags"),
        (r"(?i:abc)", "inline flags"),
        (r"(?>a+)", "atomic group"),
        (r"^(a+)+$", None),
        (r"(?=a)b", None),
    ],
)
def test_unsupported_construct(pattern: str, construct: str | None) -> None:
    assert static.unsupported_construct(pattern) == construct


def test_named_group_pattern_is_analyzed() -> None:
    assert [finding.reason for finding in static.analyze(r"(?P<x>a+)+")] == [
        static.NESTED_QUANTIFIER,
    ]
    assert static.unsupported_construct(r"(?P<x>a+)+") is None
