"""Maven ordering (https://maven.apache.org/pom.html#version-order-specification)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from advisories.versions._base import InvalidVersion, Ordering, to_int

_TRANSITION = re.compile(r"[^0-9][0-9]|[0-9][^0-9]")
_KEYWORDS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_RELEASE = ("ga", "final", "release")


@dataclass(frozen=True)
class Token:
    prefix: str
    value: str
    is_null: bool = False


type Maven = tuple[Token, ...]


def _transitions(text: str) -> list[int]:
    # Overlapping matches are needed: "1a2" has two transitions.
    return [index + 1 for index in range(len(text) - 1) if _TRANSITION.match(text, index)]


def parse(version: str) -> Maven:
    tokens: list[Token] = []
    raw = re.split(r"([-.])", version)
    for index in range(0, len(raw), 2):
        prefix = "" if index == 0 else raw[index - 1]
        piece = raw[index]
        previous = 0
        for count, end in enumerate([*_transitions(piece), len(piece)]):
            if count > 0:
                prefix = "-"
            current = piece[previous:end].lower() or "0"
            if current == "cr":
                current = "rc"
            if current in _RELEASE:
                current = ""
            if end != len(piece):
                current = _SHORT.get(current, current)
            number = to_int(current)
            if number is not None:
                current = str(number)
            tokens.append(Token(prefix, current))
            previous = end
    # Trailing "null" values are trimmed, again at every hyphen from the end.
    index = len(tokens) - 1
    while index > 0:
        if tokens[index].value in ("0", "", "final", "ga"):
            del tokens[index]
            index -= 1
            continue
        while index >= 0 and tokens[index].prefix != "-":
            index -= 1
        index -= 1
    return tuple(tokens)


def _null_for(token: Token) -> Token:
    if token.prefix == ".":
        return Token(".", "" if token.value == "sp" else "0", is_null=True)
    if token.prefix == "-":
        return Token("-", "", is_null=True)
    raise InvalidVersion(f"unknown prefix {token.prefix!r}")


def _qualifier_order(token: Token) -> int:
    numeric = to_int(token.value) is not None
    if token.prefix == "-":
        return 2 if numeric else 1
    if token.prefix == ".":
        return 3 if numeric else 0
    raise InvalidVersion(f"unknown prefix {token.prefix!r}")


def _keyword_order(value: str) -> int:
    return _KEYWORDS.index(value) if value in _KEYWORDS else len(_KEYWORDS)


def _token_less(a: Token, b: Token) -> bool:
    if a.prefix != b.prefix:
        return _qualifier_order(a) < _qualifier_order(b)
    left, right = to_int(a.value), to_int(b.value)
    if left is not None and right is not None:
        return left < right
    if left is not None and not a.is_null:
        return False
    if right is not None and not b.is_null:
        return True
    left_order, right_order = _keyword_order(a.value), _keyword_order(b.value)
    if left_order == right_order == len(_KEYWORDS):
        return a.value < b.value
    return left_order < right_order


def _same(a: Token, b: Token) -> bool:
    return a.prefix == b.prefix and a.value == b.value


def compare(a: Maven, b: Maven) -> int:
    if len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True)):
        return 0
    for index in range(max(len(a), len(b))):
        left = a[index] if index < len(a) else _null_for(b[index])
        right = b[index] if index < len(b) else _null_for(a[index])
        if _same(left, right):
            continue
        return -1 if _token_less(left, right) else 1
    return 1


ORDERING = Ordering("maven", parse, compare)
