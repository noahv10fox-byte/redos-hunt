"""Tests for pattern extraction from source files and text lists."""

from __future__ import annotations

import pytest

from redos_hunt.extract import extract_line, extract_text


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('P = re.compile(r"^(a+)+$")', ["^(a+)+$"]),
        ("P = re.compile(r'^(a+)+$')", ["^(a+)+$"]),
        ('re.match("^[a-z]+$", value)', ["^[a-z]+$"]),
        ('re.sub(r"a+", "", text)', ["a+"]),
        ('re.compile(rb"a+")', []),
        ('re.compile(f"a{value}")', []),
        ("re.compile(unknown)", []),
        ("# just a comment", []),
    ],
)
def test_python_lines(line: str, expected: list[str]) -> None:
    assert extract_line(line, ".py") == expected


def test_python_invalid_literal_is_skipped() -> None:
    assert extract_line('re.compile("unterminated)', ".py") == []


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("const p = /^(\\w+)*$/;", ["^(\\w+)*$"]),
        ("  const p = /a|b/g;", ["a|b"]),
        ('const p = new RegExp("\\\\d+");', ["\\d+"]),
        ('const p = RegExp("a+");', ["a+"]),
        ("// const p = /(a+)+/;", []),
        ("  * const p = /(a+)+/;", []),
        ("const p = unknown / 2 / 3;", []),
        ('const p = new RegExp("");', []),
    ],
)
def test_javascript_lines(line: str, expected: list[str]) -> None:
    assert extract_line(line, ".js") == expected


def test_typescript_regex_literal() -> None:
    assert extract_line("export const EMAIL = /^[a-z]{2,4}$/;", ".ts") == ["^[a-z]{2,4}$"]


def test_js_escape_sequences() -> None:
    assert extract_line('const p = new RegExp("a\\tb");', ".js") == ["a\tb"]


def test_js_unicode_escape() -> None:
    assert extract_line('const p = new RegExp("\\u0041+");', ".js") == ["A+"]


def test_js_bad_unicode_escape_keeps_character() -> None:
    assert extract_line('const p = new RegExp("\\uZZZZ");', ".js") == ["uZZZZ"]


def test_js_escaped_slash_in_literal() -> None:
    assert extract_line("const p = /a\\/b/;", ".js") == ["a/b"]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("^(a+)+$", ["^(a+)+$"]),
        ("   ^[a-z]+$  ", ["^[a-z]+$"]),
        ("", []),
        ("   ", []),
        ("# a comment", []),
    ],
)
def test_text_lines(line: str, expected: list[str]) -> None:
    assert extract_line(line, ".txt") == expected


def test_unknown_suffix_is_ignored() -> None:
    assert extract_line("^(a+)+$", ".rb") == []


def test_line_numbers_are_reported() -> None:
    text = "\n".join(["", "^(a+)+$", "", "^[a-z]+$"])
    found = extract_text(text, ".txt")
    assert [(item.line, item.pattern) for item in found] == [
        (2, "^(a+)+$"),
        (4, "^[a-z]+$"),
    ]
