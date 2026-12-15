"""A small regular-expression parser.

Only the structure is kept: sequences, alternations, groups, repeats, character
classes, literals, anchors and back references.  The parser is deliberately
independent of the private ``re`` internals so it works on every supported
Python version and stays standard-library only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

SEQ: Final = "seq"
ALT: Final = "alt"
GROUP: Final = "group"
REPEAT: Final = "repeat"
LITERAL: Final = "literal"
CLASS: Final = "class"
ANY: Final = "any"
ANCHOR: Final = "anchor"
BACKREF: Final = "backref"
EMPTY: Final = "empty"


class RegexParseError(ValueError):
    """The pattern is not valid for this parser."""


@dataclass(frozen=True)
class Node:
    """One node of a parsed regular expression."""

    kind: str
    children: tuple[Node, ...] = ()
    value: str = ""
    min: int = 1
    max: int | None = 1

    @property
    def is_unbounded_repeat(self) -> bool:
        return self.kind == REPEAT and self.max is None


class _Parser:
    def __init__(self, pattern: str) -> None:
        self._src = pattern
        self._pos = 0

    def parse(self) -> Node:
        node = self._parse_alt()
        if self._pos != len(self._src):
            raise RegexParseError(f"unexpected '{self._src[self._pos]}' at offset {self._pos}")
        return node

    def _peek(self) -> str:
        if self._pos >= len(self._src):
            return ""
        return self._src[self._pos]

    def _parse_alt(self) -> Node:
        branches = [self._parse_seq()]
        while self._peek() == "|":
            self._pos += 1
            branches.append(self._parse_seq())
        if len(branches) == 1:
            return branches[0]
        return Node(ALT, tuple(branches))

    def _parse_seq(self) -> Node:
        items: list[Node] = []
        while True:
            ch = self._peek()
            if ch == "" or ch in "|)":
                break
            atom = self._parse_atom()
            items.append(self._parse_quantifier(atom))
        if not items:
            return Node(EMPTY)
        if len(items) == 1:
            return items[0]
        return Node(SEQ, tuple(items))

    def _parse_atom(self) -> Node:
        ch = self._peek()
        if ch == "(":
            return self._parse_group()
        if ch == "[":
            return self._parse_class()
        if ch == "\\":
            return self._parse_escape()
        self._pos += 1
        if ch == ".":
            return Node(ANY)
        if ch in "^$":
            return Node(ANCHOR, value=ch)
        return Node(LITERAL, value=ch)

    def _parse_group(self) -> Node:
        self._pos += 1  # "("
        kind = "capturing"
        if self._peek() == "?":
            self._pos += 1
            marker = self._peek()
            if marker == ":":
                self._pos += 1
                kind = "noncapturing"
            elif marker == "=":
                self._pos += 1
                kind = "lookahead"
            elif marker == "!":
                self._pos += 1
                kind = "neg_lookahead"
            elif marker == ">":
                self._pos += 1
                kind = "atomic"
            elif marker == "<":
                self._pos += 1
                if self._peek() == "=":
                    self._pos += 1
                    kind = "lookbehind"
                elif self._peek() == "!":
                    self._pos += 1
                    kind = "neg_lookbehind"
                else:
                    end = self._src.find(">", self._pos)
                    if end < 0:
                        raise RegexParseError("unterminated group name")
                    self._pos = end + 1
            elif marker == "P":
                self._pos += 1
                if self._peek() == "<":
                    end = self._src.find(">", self._pos)
                    if end < 0:
                        raise RegexParseError("unterminated group name")
                    self._pos = end + 1
                elif self._peek() == "=":
                    end = self._src.find(")", self._pos)
                    if end < 0:
                        raise RegexParseError("unterminated group reference")
                    name = self._src[self._pos + 1 : end]
                    self._pos = end + 1
                    return Node(BACKREF, value=name)
                else:
                    raise RegexParseError("bad (?P group")
            elif marker == "#":
                end = self._src.find(")", self._pos)
                if end < 0:
                    raise RegexParseError("unterminated comment group")
                self._pos = end + 1
                return Node(EMPTY)
            else:
                return self._parse_flags()
        body = self._parse_alt()
        if self._peek() != ")":
            raise RegexParseError("missing ')'")
        self._pos += 1
        return Node(GROUP, (body,), value=kind)

    def _parse_flags(self) -> Node:
        start = self._pos
        while self._peek() and self._peek() in "aiLmsux-":
            self._pos += 1
        if self._pos == start:
            raise RegexParseError(f"unsupported group prefix at offset {start}")
        if self._peek() == ")":
            self._pos += 1
            return Node(EMPTY)
        if self._peek() == ":":
            self._pos += 1
            body = self._parse_alt()
            if self._peek() != ")":
                raise RegexParseError("missing ')'")
            self._pos += 1
            return Node(GROUP, (body,), value="noncapturing")
        raise RegexParseError(f"bad group prefix at offset {start}")

    def _parse_class(self) -> Node:
        start = self._pos
        self._pos += 1  # "["
        if self._peek() == "^":
            self._pos += 1
        if self._peek() == "]":
            self._pos += 1
        while self._pos < len(self._src):
            ch = self._src[self._pos]
            if ch == "\\":
                self._pos += 2
                continue
            self._pos += 1
            if ch == "]":
                return Node(CLASS, value=self._src[start : self._pos])
        raise RegexParseError("unterminated character class")

    def _parse_escape(self) -> Node:
        self._pos += 1
        if self._pos >= len(self._src):
            raise RegexParseError("trailing backslash")
        ch = self._src[self._pos]
        self._pos += 1
        if ch in "pP" and self._peek() == "{":
            start = self._pos
            end = self._src.find("}", self._pos)
            if end < 0:
                raise RegexParseError("unterminated unicode property")
            self._pos = end + 1
            return Node(CLASS, value="\\" + ch + self._src[start : self._pos])
        if ch in "wdsWDS":
            return Node(CLASS, value="\\" + ch)
        if ch in "bBAZz":
            return Node(ANCHOR, value=ch)
        if ch.isdigit():
            digits = ch
            while self._peek().isdigit():
                digits += self._peek()
                self._pos += 1
            return Node(BACKREF, value=digits)
        escaped = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "0": "\0"}
        return Node(LITERAL, value=escaped.get(ch, ch))

    def _parse_quantifier(self, atom: Node) -> Node:
        ch = self._peek()
        if ch == "*":
            self._pos += 1
            return self._finish(Node(REPEAT, (atom,), min=0, max=None))
        if ch == "+":
            self._pos += 1
            return self._finish(Node(REPEAT, (atom,), min=1, max=None))
        if ch == "?":
            self._pos += 1
            return self._finish(Node(REPEAT, (atom,), min=0, max=1))
        if ch == "{":
            bounds = self._try_braces()
            if bounds is not None:
                low, high = bounds
                return self._finish(Node(REPEAT, (atom,), min=low, max=high))
        return atom

    def _finish(self, node: Node) -> Node:
        # Lazy ("*?") and possessive ("*+") suffixes do not change the shape.
        suffix = self._peek()
        if suffix and suffix in "?+":
            self._pos += 1
        return node

    def _try_braces(self) -> tuple[int, int | None] | None:
        rest = self._src[self._pos :]
        end = rest.find("}")
        if end < 0:
            return None
        body = rest[1:end]
        if not body or not all(ch.isdigit() or ch == "," for ch in body):
            return None
        low_text, sep, high_text = body.partition(",")
        if not sep:
            if not low_text.isdigit():
                return None
            value = int(low_text)
            self._pos += end + 1
            return (value, value)
        low = int(low_text) if low_text else 0
        high = int(high_text) if high_text else None
        if high is not None and high < low:
            return None
        self._pos += end + 1
        return (low, high)


def parse(pattern: str) -> Node:
    """Parse ``pattern`` into a :class:`Node` tree."""
    return _Parser(pattern).parse()
