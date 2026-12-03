"""apk ordering (Alpine and relatives)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from advisories.versions._base import Ordering, cmp

_NUMBERS = re.compile(r"(?:([0-9]+)\.?)*")
_SUFFIX = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)([0-9]*)")
_HASH = re.compile(r"~[0-9a-f]+")
_BUILD = re.compile(r"-r([0-9]*)")
_SUFFIX_ORDER = ("alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p")
# osv-scalibr pads a missing suffix with weight 5, which makes "1.0" equal "1.0_cvs".
_NO_SUFFIX = (5, 0)


@dataclass(frozen=True)
class Apk:
    original: str
    invalid: bool
    remainder: str
    # (text, value, position) of every number component
    numbers: tuple[tuple[str, int, int], ...]
    letter: str
    suffixes: tuple[tuple[int, int], ...]
    build: int


def parse(version: str) -> Apk:
    text = version
    numbers: list[tuple[str, int, int]] = []
    head = _NUMBERS.match(text)
    if head and head.group(0):
        for position, digits in enumerate(head.group(0).split(".")):
            if not digits:
                break
            numbers.append((digits, int(digits), position))
        text = text[head.end() :]
    letter = ""
    if text[:1] and "a" <= text[0] <= "z":
        letter = text[0]
        text = text[1:]
    suffixes: list[tuple[int, int]] = []
    for match in _SUFFIX.finditer(text):
        suffixes.append((_SUFFIX_ORDER.index(match.group(1)), int(match.group(2) or "0")))
        text = text.removeprefix(match.group(0))
    commit = _HASH.match(text)
    if commit:
        text = text[commit.end() :]
    invalid = False
    build = 0
    if text:
        release = _BUILD.match(text)
        if release is None:
            invalid = True
        else:
            build = int(release.group(1) or "0")
            text = text[release.end() :]
    return Apk(version, invalid, text, tuple(numbers), letter, tuple(suffixes), build)


def _compare_number(a: tuple[str, int, int], b: tuple[str, int, int]) -> int:
    # After the first component, a leading zero makes the comparison textual.
    if a[2] != 0 and b[2] != 0 and (a[0][0] == "0" or b[0][0] == "0"):
        return cmp(a[0], b[0])
    return cmp(a[1], b[1])


def compare(a: Apk, b: Apk) -> int:
    if a.invalid and b.invalid:
        return cmp(a.original, b.original)
    zero = ("0", 0, 0)
    for index in range(max(len(a.numbers), len(b.numbers))):
        left = a.numbers[index] if index < len(a.numbers) else zero
        right = b.numbers[index] if index < len(b.numbers) else zero
        diff = _compare_number(left, right)
        if diff:
            return diff
    if a.letter != b.letter:
        if not a.letter:
            return -1
        if not b.letter:
            return 1
        return cmp(a.letter, b.letter)
    for index in range(max(len(a.suffixes), len(b.suffixes))):
        left_suffix = a.suffixes[index] if index < len(a.suffixes) else _NO_SUFFIX
        right_suffix = b.suffixes[index] if index < len(b.suffixes) else _NO_SUFFIX
        if left_suffix != right_suffix:
            return cmp(left_suffix, right_suffix)
    if a.build != b.build:
        return cmp(a.build, b.build)
    if bool(a.remainder) != bool(b.remainder):
        return -1 if a.remainder else 1
    return 0


ORDERING = Ordering("apk", parse, compare)
