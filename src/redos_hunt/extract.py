"""Find candidate regexes in source files and in plain text lists."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

TEXT_SUFFIXES = frozenset({".txt"})
SOURCE_SUFFIXES = frozenset({".py", ".js", ".ts"})

_PY_STRING = (
    r"(?P<prefix>[rRbBuUfF]{0,2})(?P<quote>\"|')"
    r"(?P<body>(?:\\.|(?!(?P=quote))[^\\\n])*)(?P=quote)"
)
_PY_RE_CALL = re.compile(
    r"\bre\.(?:compile|match|search|fullmatch|split|findall|finditer|sub|subn)\s*\(\s*" + _PY_STRING
)
_JS_STRING = r"""(?P<quote>"|')(?P<body>(?:\\.|(?!(?P=quote))[^\\\n])*)(?P=quote)"""
_JS_REGEXP_CTOR = re.compile(r"\bnew\s+RegExp\s*\(\s*" + _JS_STRING)
_JS_REGEXP_CALL = re.compile(r"(?<![.\w])RegExp\s*\(\s*" + _JS_STRING)
_JS_REGEX_LITERAL = re.compile(r"(?:(?<=[=(:,!\[{])\s*/(?P<body>(?:\\.|[^/\\\n])+)/[dgimsuyv]*)")
_JS_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "0": "\0"}


@dataclass(frozen=True)
class Extracted:
    """One candidate pattern and the 1-based line where it was found."""

    line: int
    pattern: str


def _unescape_js(body: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(body):
        ch = body[index]
        if ch == "\\" and index + 1 < len(body):
            nxt = body[index + 1]
            if nxt in _JS_ESCAPES:
                out.append(_JS_ESCAPES[nxt])
            elif nxt == "u" and index + 6 <= len(body):
                try:
                    out.append(chr(int(body[index + 2 : index + 6], 16)))
                    index += 6
                    continue
                except ValueError:
                    # Keep the text so the pattern is not cut short.
                    out.append("u")
                    index += 2
                    continue
            else:
                out.append(nxt)
            index += 2
            continue
        out.append(ch)
        index += 1
    return "".join(out)


def _python_pattern(match: re.Match[str]) -> str | None:
    prefix = match.group("prefix").lower()
    if "f" in prefix or "b" in prefix:
        return None
    literal = match.group("prefix") + match.group("quote") + match.group("body")
    literal += match.group("quote")
    try:
        value = ast.literal_eval(literal)
    except (ValueError, SyntaxError):
        return None
    return value if isinstance(value, str) else None


def _js_pattern(match: re.Match[str]) -> str | None:
    if "body" not in match.groupdict():
        return None
    value = _unescape_js(match.group("body"))
    return value or None


def _from_python(line: str) -> list[str]:
    found: list[str] = []
    for match in _PY_RE_CALL.finditer(line):
        pattern = _python_pattern(match)
        if pattern:
            found.append(pattern)
    return found


def _strip_js_comment(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*"):
        return ""
    return line


def _from_js(line: str) -> list[str]:
    line = _strip_js_comment(line)
    if not line:
        return []
    found: list[str] = []
    for match in _JS_REGEXP_CTOR.finditer(line):
        pattern = _js_pattern(match)
        if pattern:
            found.append(pattern)
    for match in _JS_REGEXP_CALL.finditer(line):
        pattern = _js_pattern(match)
        if pattern:
            found.append(pattern)
    for match in _JS_REGEX_LITERAL.finditer(line):
        literal = match.group("body").replace("\\/", "/")
        if literal:
            found.append(literal)
    unique: list[str] = []
    for pattern in found:
        if pattern not in unique:
            unique.append(pattern)
    return unique


def _from_text(line: str) -> list[str]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return []
    return [stripped]


def extract_line(line: str, suffix: str) -> list[str]:
    """Return the candidate patterns on one line of a file with ``suffix``."""
    suffix = suffix.lower()
    if suffix in TEXT_SUFFIXES:
        return _from_text(line)
    if suffix == ".py":
        return _from_python(line)
    if suffix in {".js", ".ts"}:
        return _from_js(line)
    return []


def extract_text(text: str, suffix: str) -> list[Extracted]:
    """Return every candidate pattern in ``text`` with its line number."""
    found: list[Extracted] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for pattern in extract_line(line, suffix):
            found.append(Extracted(line=number, pattern=pattern))
    return found
