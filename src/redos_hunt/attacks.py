"""Build the inputs that make a backtracking regex slow."""

from __future__ import annotations

from typing import Final

from .regex_ast import CLASS, LITERAL, Node, parse

FILLERS: Final = "abcxyz019"
FAIL_CHARS: Final = "!@#~"
SMALL_CLASS: Final = 8


def _collect_literals(node: Node, out: set[str]) -> None:
    if node.kind == LITERAL and node.value:
        out.add(node.value)
    elif node.kind == CLASS:
        out.update(_class_chars(node.value))
    for child in node.children:
        _collect_literals(child, out)


def _class_chars(raw: str) -> set[str]:
    if raw.startswith("\\p") or raw.startswith("\\P"):
        return set()
    body = raw[1:-1]
    if body.startswith("^"):
        return set()
    chars: set[str] = set()
    index = 0
    while index < len(body):
        ch = body[index]
        if ch == "\\" and index + 1 < len(body):
            nxt = body[index + 1]
            if nxt == "d":
                chars.update("0123456789")
            elif nxt == "w":
                chars.update("abcXYZ019_")
            elif nxt == "s":
                chars.add(" ")
            elif nxt.isalnum():
                chars.add(nxt)
            index += 2
        elif index + 2 < len(body) and body[index + 1] == "-":
            low, high = ch, body[index + 2]
            if ord(low) <= ord(high):
                chars.update(chr(code) for code in range(ord(low), ord(high) + 1))
            index += 3
        else:
            chars.add(ch)
            index += 1
        if len(chars) > SMALL_CLASS:
            return set()
    return chars


def _longest_run(node: Node) -> str:
    best = ""
    current = ""
    for child in node.children:
        if child.kind == LITERAL and child.value:
            current += child.value
            if len(current) > len(best):
                best = current
        else:
            current = ""
        inner = _longest_run(child)
        if len(inner) > len(best):
            best = inner
    return best


def longest_literal_run(pattern: str) -> str:
    """Longest run of literal characters in ``pattern`` (best effort)."""
    try:
        root = parse(pattern)
    except ValueError:
        return ""
    return _longest_run(root)


def literal_chars(pattern: str) -> set[str]:
    """Concrete characters that appear in ``pattern`` (best effort)."""
    try:
        root = parse(pattern)
    except ValueError:
        return set()
    chars: set[str] = set()
    _collect_literals(root, chars)
    return chars


def attack_strings(pattern: str, length: int, limit: int = 3) -> list[str]:
    """Return up to ``limit`` inputs of ``length`` characters that can force backtracking.

    The first candidate repeats a character that the pattern can match and then adds
    a character that it cannot match, which makes the whole match fail at the end.
    The next candidates use a character that is outside the pattern, which is the
    classic shape for ``.*``-based polynomial backtracking.
    """
    literals = literal_chars(pattern)
    fillers = [ch for ch in FILLERS if ch not in literals] or ["a"]
    fill = fillers[0]
    fail = next(
        (ch for ch in FAIL_CHARS + FILLERS if ch not in literals and ch != fill),
        "!",
    )
    candidates: list[str] = []
    for literal in sorted(literals)[:2]:
        candidates.append(literal * length + fail)
    unit = longest_literal_run(pattern)
    if len(unit) >= 2:
        repeats = length // len(unit) + 1
        candidates.append((unit * repeats)[:length] + fail)
    candidates.append(fill * length + fail)
    candidates.append(fill * length)
    seen: set[str] = set()
    unique: list[str] = []
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        unique.append(candidate)
    return unique[:limit]
