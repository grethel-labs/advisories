"""Composer/Packagist ordering (PHP ``version_compare`` after Composer's "v" trimming)."""

from __future__ import annotations

import re

from advisories.versions._base import InvalidVersion, Ordering, cmp, to_int

_SEPARATORS = re.compile(r"[-_+]")
_NON_DIGIT_TO_DIGIT = re.compile(r"([^0-9.])([0-9])")
_DIGIT_TO_NON_DIGIT = re.compile(r"([0-9])([^0-9.])")
_SPECIALS = ("dev", "a", "b", "rc", "#", "p")
_C_INT = re.compile(r"[+-]?[0-9]+\Z")


def _weigh(part: str) -> int:
    if part.startswith("RC"):
        return 3
    for weight, special in enumerate(_SPECIALS):
        if part.startswith(special):
            return weight
    return 0


def _compare(a: list[str], b: list[str]) -> int:
    for left, right in zip(a, b, strict=False):
        left_number, right_number = to_int(left), to_int(right)
        if left_number is not None and right_number is not None:
            diff = cmp(left_number, right_number)
        elif left_number is None and right_number is None:
            diff = cmp(_weigh(left), _weigh(right))
        elif left_number is not None:
            diff = cmp(_weigh("#"), _weigh(right))
        else:
            diff = cmp(_weigh(left), _weigh("#"))
        if diff:
            return diff
    if len(a) > len(b):
        if _C_INT.match(a[len(b)]):
            return 1
        return _compare(a[len(b) :], ["#"])
    if len(a) < len(b):
        if _C_INT.match(b[len(a)]):
            return -1
        return _compare(["#"], b[len(a) :])
    return 0


def parse(version: str) -> list[str]:
    if "#" in version:
        # osv.dev refuses these: "#" compares equal to every number.
        raise InvalidVersion(version)
    text = version.removeprefix("v").removeprefix("V")
    text = _SEPARATORS.sub(".", text)
    text = _NON_DIGIT_TO_DIGIT.sub(r"\1.\2", text)
    text = _DIGIT_TO_NON_DIGIT.sub(r"\1.\2", text)
    return text.split(".")


ORDERING = Ordering("packagist", parse, _compare)
