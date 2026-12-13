"""Tests for the small regex parser."""

from __future__ import annotations

import pytest

from redos_hunt.regex_ast import (
    ALT,
    ANCHOR,
    ANY,
    BACKREF,
    CLASS,
    EMPTY,
    GROUP,
    LITERAL,
    REPEAT,
    SEQ,
    RegexParseError,
    parse,
)


def test_sequence_and_literals() -> None:
    node = parse("abc")
    assert node.kind == SEQ
    assert [child.value for child in node.children] == ["a", "b", "c"]


def test_alternation_of_two_literals() -> None:
    node = parse("a|b")
    assert node.kind == ALT
    assert len(node.children) == 2


def test_dot_and_anchor() -> None:
    nodes = parse("^.$").children
    assert [item.kind for item in nodes] == [ANCHOR, ANY, ANCHOR]


def test_plus_is_unbounded_repeat() -> None:
    node = parse("a+")
    assert node.kind == REPEAT
    assert (node.min, node.max) == (1, None)
    assert node.is_unbounded_repeat


def test_star_and_question() -> None:
    star = parse("a*")
    question = parse("a?")
    assert (star.min, star.max) == (0, None)
    assert (question.min, question.max) == (0, 1)
    assert not question.is_unbounded_repeat


def test_lazy_and_possessive_suffixes() -> None:
    lazy = parse("a+?")
    possessive = parse("a*+")
    assert lazy.max is None
    assert possessive.max is None


def test_bounded_braces() -> None:
    node = parse(r"\d{1,5}")
    assert node.kind == REPEAT
    assert (node.min, node.max) == (1, 5)


def test_exact_count_braces() -> None:
    node = parse("a{3}")
    assert (node.min, node.max) == (3, 3)


def test_open_ended_braces() -> None:
    node = parse("a{2,}")
    assert (node.min, node.max) == (2, None)


def test_braces_without_lower_bound() -> None:
    node = parse("a{,3}")
    assert (node.min, node.max) == (0, 3)


def test_invalid_braces_are_literals() -> None:
    node = parse("a{b}")
    assert node.kind == SEQ
    assert node.children[1].kind == LITERAL


def test_reversed_braces_are_literals() -> None:
    node = parse("a{5,2}")
    assert node.kind == SEQ


def test_character_classes() -> None:
    named = parse(r"[^]a]")
    shorthand = parse(r"\w+")
    assert named.kind == CLASS
    assert shorthand.kind == REPEAT
    assert shorthand.children[0].value == "\\w"


def test_escapes() -> None:
    assert parse(r"\.").value == "."
    assert parse(r"\n").value == "\n"
    assert parse(r"\b").kind == ANCHOR


def test_backreference_by_number() -> None:
    node = parse(r"(a)\1")
    assert node.children[1].kind == BACKREF


def test_named_group_and_named_backreference() -> None:
    group = parse("(?P<word>a)")
    backref = parse("(?P=word)")
    assert group.kind == GROUP
    assert group.value == "capturing"
    assert backref.kind == BACKREF
    assert backref.value == "word"


def test_group_kinds() -> None:
    assert parse("(?:a)").value == "noncapturing"
    assert parse("(?=a)").value == "lookahead"
    assert parse("(?!a)").value == "neg_lookahead"
    assert parse("(?<=a)").value == "lookbehind"
    assert parse("(?<!a)").value == "neg_lookbehind"
    assert parse("(?>a)").value == "atomic"
    assert parse("(?<name>a)").value == "capturing"


def test_inline_flags() -> None:
    kinds = [child.kind for child in parse("(?i)abc").children]
    assert kinds[1:] == [LITERAL, LITERAL, LITERAL]
    scoped = parse("(?i:abc)")
    assert scoped.kind == GROUP
    assert scoped.value == "noncapturing"


def test_comment_group_is_empty() -> None:
    node = parse("(?# note)abc")
    assert node.children[0].kind == EMPTY


def test_empty_pattern() -> None:
    assert parse("").kind == EMPTY


@pytest.mark.parametrize(
    "pattern",
    ["(a", "a)", "[a", "\\", "(?P<name", "(?P=name", "(?#open", "(?X)", "(?Px)"],
)
def test_invalid_patterns_raise(pattern: str) -> None:
    with pytest.raises(RegexParseError):
        parse(pattern)
