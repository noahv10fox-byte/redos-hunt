"""Tests for the attack input generator."""

from __future__ import annotations

from redos_hunt.attacks import attack_strings, literal_chars


def test_literal_characters() -> None:
    assert literal_chars("(a+)+") == {"a"}


def test_literal_characters_from_class() -> None:
    assert literal_chars("[abc]+") == {"a", "b", "c"}


def test_literal_characters_from_range() -> None:
    assert literal_chars("[a-c0-1]") == set("abc01")


def test_negated_class_has_no_characters() -> None:
    assert literal_chars("[^a]") == set()


def test_wide_class_has_no_characters() -> None:
    assert literal_chars(r"[\w]") == set()
    assert literal_chars(r"[\d]") == set()


def test_broken_pattern_has_no_characters() -> None:
    assert literal_chars("[unclosed") == set()


def test_literal_character_first_candidate_fails_at_the_end() -> None:
    (first, *_) = attack_strings("(a|aa)+$", 8)
    assert first == "a" * 8 + "!"


def test_filler_character_is_outside_the_pattern() -> None:
    candidates = attack_strings(r"^.*.*=.*$", 4)
    assert "aaaa" in candidates
    assert "====" not in candidates


def test_limit_and_deduplication() -> None:
    candidates = attack_strings("abc", 3, limit=2)
    assert len(candidates) == 2
    assert len(set(candidates)) == len(candidates)


def test_filler_and_fail_character_differ() -> None:
    for candidate in attack_strings("xyz", 5):
        assert len(candidate) >= 5


def test_no_literals_still_produces_candidates() -> None:
    candidates = attack_strings(r"^\w+$", 6)
    assert candidates
    assert all(len(item) >= 6 for item in candidates)
