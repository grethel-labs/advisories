"""Shared pieces of the version comparators.

The comparators follow the algorithms of the ``semantic`` package of
osv-scalibr (https://github.com/google/osv-scalibr, Apache-2.0), which is what
osv.dev itself uses to match versions. Being equal to osv.dev is the goal of
this service, so their behaviour, including the lenient handling of odd
version strings, is kept on purpose.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

_INT = re.compile(r"[+-]?[0-9]+\Z")


class InvalidVersion(ValueError):
    """The string is not a version in this ordering."""


def to_int(text: str) -> int | None:
    """An integer the way Go's ``big.Int.SetString(s, 10)`` reads it, or None."""
    if _INT.match(text):
        return int(text)
    return None


def cmp(a: Any, b: Any) -> int:
    return int(a > b) - int(a < b)


@dataclass(frozen=True)
class Ordering:
    """A version ordering: parse a string, compare two parsed versions."""

    name: str
    parse: Callable[[str], Any]
    compare: Callable[[Any, Any], int]
    # True when parsed versions order themselves with ``<`` (faster to sort).
    native: bool = False
