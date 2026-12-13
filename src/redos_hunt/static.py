"""Static rules that find the classic catastrophic-backtracking shapes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from .regex_ast import (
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
    Node,
    parse,
)

NESTED_QUANTIFIER: Final = "nested_quantifier"
REPEATED_SEQUENCE_QUANTIFIER: Final = "repeated_sequence_quantifier"
OVERLAPPING_ALTERNATION: Final = "overlapping_alternation"
DOT_STAR_BACKTRACKING: Final = "dot_star_backtracking"

REASON_ORDER: Final = (
    NESTED_QUANTIFIER,
    REPEATED_SEQUENCE_QUANTIFIER,
    OVERLAPPING_ALTERNATION,
    DOT_STAR_BACKTRACKING,
)

SEVERITY: Final[dict[str, str]] = {
    NESTED_QUANTIFIER: "high",
    REPEATED_SEQUENCE_QUANTIFIER: "high",
    OVERLAPPING_ALTERNATION: "high",
    DOT_STAR_BACKTRACKING: "medium",
}

WHY: Final[dict[str, str]] = {
    NESTED_QUANTIFIER: (
        "An unbounded quantifier sits directly inside a group that is repeated "
        "without a bound, so the engine can split the same text many ways."
    ),
    REPEATED_SEQUENCE_QUANTIFIER: (
        "A repeated group contains a sequence with another unbounded quantifier, "
        "so the same text can be divided in many ways."
    ),
    OVERLAPPING_ALTERNATION: (
        "A repeated group has alternatives that can match the same text, so every "
        "alternative is retried at the same position."
    ),
    DOT_STAR_BACKTRACKING: (
        "`.*` is followed by a part that can fail, so the engine retries every "
        "split of the input before it gives up."
    ),
}

WILD: Final = "*"
EMPTY_TOKEN: Final = ""
WIDE_CLASS_LIMIT: Final = 48


@dataclass(frozen=True)
class StaticFinding:
    """One reason why a pattern looks dangerous."""

    reason: str
    severity: str
    message: str


def analyze(pattern: str) -> list[StaticFinding]:
    """Return the static findings for ``pattern``, one per reason, in a stable order."""
    try:
        root = parse(pattern)
    except ValueError:
        return []
    found: dict[str, StaticFinding] = {}
    _visit(root, found)
    return [found[reason] for reason in REASON_ORDER if reason in found]


def _add(found: dict[str, StaticFinding], reason: str) -> None:
    if reason in found:
        return
    found[reason] = StaticFinding(reason=reason, severity=SEVERITY[reason], message=WHY[reason])


def _visit(node: Node, found: dict[str, StaticFinding]) -> None:
    if node.kind == REPEAT:
        body = node.children[0]
        if node.max is None:
            if _find_unbounded_repeat(body) is not None:
                reason = (
                    NESTED_QUANTIFIER if _is_bare_repeat(body) else REPEATED_SEQUENCE_QUANTIFIER
                )
                _add(found, reason)
            if _has_overlapping_alternation(body):
                _add(found, OVERLAPPING_ALTERNATION)
        _visit(body, found)
        return
    if node.kind == SEQ and _has_dot_star_failure(node):
        _add(found, DOT_STAR_BACKTRACKING)
    for child in node.children:
        _visit(child, found)


def _find_unbounded_repeat(node: Node) -> Node | None:
    for child in node.children:
        if child.is_unbounded_repeat:
            return child
        nested = _find_unbounded_repeat(child)
        if nested is not None:
            return nested
    return None


def _is_bare_repeat(node: Node) -> bool:
    current = node
    while current.kind == GROUP:
        current = current.children[0]
    return current.kind == REPEAT


def _has_overlapping_alternation(node: Node) -> bool:
    if node.kind == ALT and _alternatives_overlap(node):
        return True
    return any(_has_overlapping_alternation(child) for child in node.children)


def _alternatives_overlap(node: Node) -> bool:
    branches = node.children
    for index, branch in enumerate(branches):
        first = _first_tokens(branch)
        for other in branches[index + 1 :]:
            if _overlap(first, _first_tokens(other)):
                return True
    return False


def _first_tokens(node: Node) -> frozenset[str]:
    if node.kind == LITERAL:
        return frozenset({node.value})
    if node.kind == ANY:
        return frozenset({WILD})
    if node.kind == CLASS:
        return frozenset(_class_tokens(node.value))
    if node.kind == ALT:
        tokens: set[str] = set()
        for branch in node.children:
            tokens |= _first_tokens(branch)
        return frozenset(tokens)
    if node.kind == GROUP:
        return _first_tokens(node.children[0])
    if node.kind == REPEAT:
        inner = _first_tokens(node.children[0])
        if node.min == 0:
            return inner | {EMPTY_TOKEN}
        return inner
    if node.kind == SEQ:
        tokens = set()
        for child in node.children:
            child_first = _first_tokens(child)
            tokens |= child_first
            if EMPTY_TOKEN not in child_first:
                break
        return frozenset(tokens)
    if node.kind == BACKREF:
        return frozenset({WILD})
    return frozenset({EMPTY_TOKEN})


def _overlap(left: frozenset[str], right: frozenset[str]) -> bool:
    if WILD in left or WILD in right:
        return True
    if EMPTY_TOKEN in left or EMPTY_TOKEN in right:
        return True
    return bool(left & right)


def _class_tokens(raw: str) -> set[str]:
    if len(raw) == 2 and raw.startswith("\\"):
        shorthand = raw[1]
        if shorthand in "wds":
            return {shorthand.upper()}
        return {WILD}
    body = raw[1:-1]
    if body.startswith("^"):
        return {WILD}
    tokens: set[str] = set()
    index = 0
    while index < len(body):
        ch = body[index]
        if ch == "\\" and index + 1 < len(body):
            nxt = body[index + 1]
            if nxt in "wds":
                tokens.add(nxt.upper())
            elif nxt in "WDS":
                tokens.add(WILD)
            else:
                tokens.add(nxt)
            index += 2
        elif index + 2 < len(body) and body[index + 1] == "-":
            low, high = ch, body[index + 2]
            if ord(low) <= ord(high):
                tokens.update(chr(code) for code in range(ord(low), ord(high) + 1))
            index += 3
        else:
            tokens.add(ch)
            index += 1
        if len(tokens) > WIDE_CLASS_LIMIT:
            return {WILD}
    if set("0123456789") <= tokens:
        tokens.add("D")
    if set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") <= tokens:
        tokens.add("W")
    return tokens


def _has_dot_star_failure(node: Node) -> bool:
    items = node.children
    for index, item in enumerate(items):
        if item.kind != REPEAT or item.max is not None:
            continue
        if item.min not in (0, 1):
            continue
        if item.children[0].kind != ANY:
            continue
        if any(_can_fail(item_after) for item_after in items[index + 1 :]):
            return True
    return False


def _can_fail(node: Node) -> bool:
    if node.kind in (LITERAL, CLASS, BACKREF):
        return True
    if node.kind in (ANY, ANCHOR):
        return False
    if node.kind == ALT:
        return True
    if node.kind == REPEAT:
        return _can_fail(node.children[0])
    if node.kind == GROUP:
        return _can_fail(node.children[0])
    if node.kind == SEQ:
        return any(_can_fail(child) for child in node.children)
    if node.kind == EMPTY:
        return False
    return False
