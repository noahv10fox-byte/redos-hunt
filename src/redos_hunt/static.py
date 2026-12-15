"""Static rules that find the classic catastrophic-backtracking shapes."""

from __future__ import annotations

import re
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
NESTED_BOUNDED_QUANTIFIER: Final = "nested_bounded_quantifier"
OVERLAPPING_ALTERNATION: Final = "overlapping_alternation"
OVERLAPPING_QUANTIFIER: Final = "overlapping_quantifier"
COMMON_PREFIX_ALTERNATION: Final = "common_prefix_alternation"
BACKREFERENCE_IN_LOOP: Final = "backreference_in_loop"
DOT_STAR_BACKTRACKING: Final = "dot_star_backtracking"

REASON_ORDER: Final = (
    NESTED_QUANTIFIER,
    REPEATED_SEQUENCE_QUANTIFIER,
    NESTED_BOUNDED_QUANTIFIER,
    OVERLAPPING_ALTERNATION,
    OVERLAPPING_QUANTIFIER,
    COMMON_PREFIX_ALTERNATION,
    BACKREFERENCE_IN_LOOP,
    DOT_STAR_BACKTRACKING,
)

SEVERITY: Final[dict[str, str]] = {
    NESTED_QUANTIFIER: "high",
    REPEATED_SEQUENCE_QUANTIFIER: "high",
    NESTED_BOUNDED_QUANTIFIER: "medium",
    OVERLAPPING_ALTERNATION: "high",
    OVERLAPPING_QUANTIFIER: "high",
    COMMON_PREFIX_ALTERNATION: "high",
    BACKREFERENCE_IN_LOOP: "high",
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
    NESTED_BOUNDED_QUANTIFIER: (
        "A bounded quantifier sits inside another repeated group, so its range is "
        "multiplied by the outer count at every position."
    ),
    OVERLAPPING_ALTERNATION: (
        "A repeated group has alternatives that can match the same text, so every "
        "alternative is retried at the same position."
    ),
    OVERLAPPING_QUANTIFIER: (
        "A quantifier repeats a group that overlaps with another part of the same "
        "group, so the same text can be split in more than one way."
    ),
    COMMON_PREFIX_ALTERNATION: (
        "A repeated group has alternatives that share a literal prefix, so the "
        "engine tries the short branch again at every position of the long one."
    ),
    BACKREFERENCE_IN_LOOP: (
        "A backreference is quantified or sits inside a repeat, so the engine "
        "searches for every way to split the captured text."
    ),
    DOT_STAR_BACKTRACKING: (
        "`.*` is followed by a part that can fail, so the engine retries every "
        "split of the input before it gives up."
    ),
}

HINTS: Final[dict[str, str]] = {
    NESTED_QUANTIFIER: "Collapse the nested repeat into one: (a+)+ -> a+.",
    REPEATED_SEQUENCE_QUANTIFIER: "Remove the inner repeat or make the group non-repeating.",
    NESTED_BOUNDED_QUANTIFIER: "Multiply the bounds into one quantifier.",
    OVERLAPPING_ALTERNATION: "Make the branches disjoint, or anchor the group.",
    COMMON_PREFIX_ALTERNATION: "Reorder branches or split the shared prefix.",
    BACKREFERENCE_IN_LOOP: "Move the backreference outside the loop.",
    DOT_STAR_BACKTRACKING: "Anchor the trailing part or use a negated class.",
    OVERLAPPING_QUANTIFIER: "Make the repeated group atomic or remove overlap.",
}

WILD: Final = "*"
EMPTY_TOKEN: Final = ""
WIDE_CLASS_LIMIT: Final = 48
MIN_COMMON_PREFIX: Final = 2

# Constructions that this parser does not model well enough to judge.  The
# scanner reports them as skipped instead of guessing, and never probes them.
UNSUPPORTED_CONSTRUCTS: Final = (
    (re.compile(r"\(\?<[=!]"), "lookbehind"),
    (re.compile(r"\\[pP]\{"), "unicode property"),
)


@dataclass(frozen=True)
class StaticFinding:
    """One reason why a pattern looks dangerous."""

    reason: str
    severity: str
    message: str
    hint: str = ""


def unsupported_construct(pattern: str) -> str | None:
    """Return the name of the first construction this tool does not analyse."""
    for matcher, name in UNSUPPORTED_CONSTRUCTS:
        if matcher.search(pattern):
            return name
    return None


def analyze(pattern: str) -> list[StaticFinding]:
    """Return the static findings for ``pattern``, one per reason, in a stable order."""
    try:
        root = parse(pattern)
    except ValueError:
        return []
    found: dict[str, StaticFinding] = {}
    _visit(root, found)
    return [found[reason] for reason in REASON_ORDER if reason in found]


def _add(found: dict[str, StaticFinding], reason: str, hint: str = "") -> None:
    if reason in found:
        return
    if not hint:
        hint = HINTS.get(reason, "")
    found[reason] = StaticFinding(
        reason=reason, severity=SEVERITY[reason], message=WHY[reason], hint=hint
    )


def _visit(node: Node, found: dict[str, StaticFinding]) -> None:
    if node.kind == REPEAT:
        body = node.children[0]
        if node.max is None and _find_unbounded_repeat(body) is not None:
            reason = NESTED_QUANTIFIER if _is_bare_repeat(body) else REPEATED_SEQUENCE_QUANTIFIER
            _add(found, reason)
        if (node.max is None or node.max > 1) and _find_bounded_repeat(body) is not None:
            _add(found, NESTED_BOUNDED_QUANTIFIER)
        alternation = _repeated_alternation_reason(body)
        if alternation is not None:
            _add(found, alternation)
        inner_repeat = _find_unbounded_repeat(body)
        if inner_repeat is not None:
            atom = inner_repeat.children[0]
            # A class/any/literal repeated inside a repeated group can be split
            # across the inner and outer quantifier on the same text.
            if atom.kind == CLASS:
                _add(found, OVERLAPPING_QUANTIFIER)
        if _contains_backref(body):
            _add(found, BACKREFERENCE_IN_LOOP)
        _visit(body, found)
        return
    if node.kind == SEQ:
        if _has_dot_star_failure(node):
            _add(found, DOT_STAR_BACKTRACKING)
        if _has_adjacent_overlapping_repeats(node):
            _add(found, OVERLAPPING_QUANTIFIER)
    for child in node.children:
        _visit(child, found)


def _is_atomic_group(node: Node) -> bool:
    return node.kind == GROUP and node.value == "atomic"


def _find_unbounded_repeat(node: Node) -> Node | None:
    if _is_atomic_group(node):
        return None
    for child in node.children:
        if child.is_unbounded_repeat:
            return child
        nested = _find_unbounded_repeat(child)
        if nested is not None:
            return nested
    return None


def _find_bounded_repeat(node: Node) -> Node | None:
    if _is_atomic_group(node):
        return None
    for child in node.children:
        if child.kind == REPEAT and child.max is not None and child.max > 1:
            return child
        nested = _find_bounded_repeat(child)
        if nested is not None:
            return nested
    return None


def _contains_backref(node: Node) -> bool:
    if node.kind == BACKREF:
        return True
    if _is_atomic_group(node):
        return False
    return any(_contains_backref(child) for child in node.children)


def _is_bare_repeat(node: Node) -> bool:
    current = node
    while current.kind == GROUP:
        current = current.children[0]
    return current.kind == REPEAT


def _repeated_alternation_reason(node: Node) -> str | None:
    """Find an alternation inside a repeated group, most specific reason first."""
    if _is_atomic_group(node):
        return None
    if node.kind == ALT:
        if _has_common_prefix_alternation(node):
            return COMMON_PREFIX_ALTERNATION
        if _alternatives_overlap(node):
            return OVERLAPPING_ALTERNATION
        if _alternatives_subset_overlap(node):
            return OVERLAPPING_QUANTIFIER
    for child in node.children:
        found = _repeated_alternation_reason(child)
        if found is not None:
            return found
    return None


def _has_common_prefix_alternation(node: Node) -> bool:
    prefixes = [_literal_prefix(branch) for branch in node.children]
    for index, first in enumerate(prefixes):
        for second in prefixes[index + 1 :]:
            shorter, longer = (first, second) if len(first) <= len(second) else (second, first)
            if len(shorter) >= MIN_COMMON_PREFIX and longer.startswith(shorter):
                return True
    return False


def _literal_prefix(node: Node) -> str:
    if node.kind == LITERAL:
        return node.value
    if node.kind == GROUP:
        return _literal_prefix(node.children[0])
    if node.kind == SEQ:
        parts = [_literal_prefix(child) for child in node.children]
        if all(parts):
            return "".join(parts)
        return ""
    return ""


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


def _token_contained(token: str, container: frozenset[str]) -> bool:
    """Whether ``token`` is a subset of (or equal to) something in ``container``."""
    if token in container:
        return True
    if token == "D" and "W" in container:
        return True
    if (token not in ("W", "D") and (token.isalnum() or token == "_")) and "W" in container:
        return True
    return bool(token not in ("W", "D") and token.isdigit() and "D" in container)


def _tokens_subset(left: frozenset[str], right: frozenset[str]) -> bool:
    if not left or not right:
        return False
    if left == right:
        return False
    return all(_token_contained(tok, right) for tok in left)


def _alternatives_subset_overlap(node: Node) -> bool:
    branches = node.children
    for index, branch in enumerate(branches):
        first = _first_tokens(branch)
        for other in branches[index + 1 :]:
            other_first = _first_tokens(other)
            if _overlap(first, other_first):
                continue
            if _tokens_subset(first, other_first) or _tokens_subset(other_first, first):
                return True
    return False


def _class_tokens(raw: str) -> set[str]:
    if raw.startswith("\\p") or raw.startswith("\\P"):
        # A Unicode property matches a large set of characters; treat it as a
        # wildcard for overlap analysis, like a negated class.
        return {WILD}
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
        after = items[index + 1 :]
        if not after:
            continue
        # A single fixed suffix anchored at the end (e.g. ``.*\.txt$``)
        # is linear, not catastrophic: there is only one place it can match.
        # Only skip when the suffix ends at an end anchor; a bare ``.*a``
        # inside a repeated group is still reported.
        ends_at_anchor = bool(after) and after[-1].kind == ANCHOR
        # A suffix with no quantifier (literals, classes, groups or
        # alternations of those) anchored at the end is linear.
        pure_literal_suffix = all(child.kind in (LITERAL, ANCHOR) for child in after)
        if pure_literal_suffix and ends_at_anchor:
            continue
        if any(_can_fail(item_after) for item_after in after):
            return True
    return False


def _as_repeat(node: Node) -> Node | None:
    if node.kind == REPEAT:
        return node
    if (
        node.kind == GROUP
        and not _is_atomic_group(node)
        and len(node.children) == 1
        and node.children[0].kind == REPEAT
    ):
        return node.children[0]
    return None


def _has_adjacent_overlapping_repeats(node: Node) -> bool:
    """Two neighbouring unbounded repeats whose first sets overlap."""
    if node.kind != SEQ or len(node.children) < 2:
        return False
    for index in range(len(node.children) - 1):
        left = _as_repeat(node.children[index])
        right = _as_repeat(node.children[index + 1])
        if left is None or right is None:
            continue
        if left.max is not None and left.max <= 1:
            continue
        if right.max is not None and right.max <= 1:
            continue
        # Backreferences are handled by their own rule; do not double-count.
        if left.children[0].kind == BACKREF or right.children[0].kind == BACKREF:
            continue
        # `.*.*` is already covered by the dot-star rule.
        if left.children[0].kind == ANY and right.children[0].kind == ANY:
            continue
        left_first = _first_tokens(left.children[0])
        right_first = _first_tokens(right.children[0])
        if _overlap(left_first, right_first):
            return True
        if _tokens_subset(left_first, right_first) or _tokens_subset(right_first, left_first):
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
