"""dpkg ordering (Debian, Ubuntu).

A version is turned into a tuple that Python compares natively, which matters
for the size of the Debian and Ubuntu data.
"""

from __future__ import annotations

import re
from typing import Any

from advisories.versions._base import InvalidVersion, Ordering, cmp, to_int

_PARTS = re.compile(r"([^0-9]*)([0-9]*)")
_END = 2
_PAD = ((_END,), 0)


def _weigh(char: str) -> int:
    if char == "~":
        return 1
    code = ord(char)
    if code < 65 or 90 < code < 97 or code > 122:
        code += 122
    return code


def _component_key(text: str) -> tuple[Any, ...]:
    pairs: list[tuple[tuple[int, ...], int]] = []
    for non_digit, digits in _PARTS.findall(text):
        if not non_digit and not digits:
            continue
        weights = (*(_weigh(c) for c in non_digit), _END)
        pairs.append((weights, int(digits) if digits else 0))
    if all(pair == _PAD for pair in pairs):
        # "", "0" and "00" are equal; two pads keep them comparable with "0~1".
        return (_PAD, _PAD)
    pairs.append(_PAD)
    return tuple(pairs)


def parse(version: str) -> tuple[Any, ...]:
    text = version.strip()
    epoch = 0
    if ":" in text:
        head, _, text = text.partition(":")
        value = to_int(head)
        if value is None:
            raise InvalidVersion(version)
        epoch = value
    if "-" in text:
        upstream, _, revision = text.rpartition("-")
    else:
        upstream, revision = text, "0"
    return (epoch, _component_key(upstream), _component_key(revision))


ORDERING = Ordering("dpkg", parse, cmp, native=True)
