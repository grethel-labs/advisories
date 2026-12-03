"""RubyGems ordering."""

from __future__ import annotations

from advisories.versions._base import Ordering, cmp, to_int

type Segments = tuple[int | str, ...]


def _canonical(version: str) -> str:
    out: list[str] = []
    check_previous = False
    previous_digit = True
    for char in version:
        if char == ".":
            check_previous = False
            out.append(".")
            continue
        digit = "0" <= char <= "9"
        if check_previous and previous_digit != digit:
            out.append(".")
        out.append(char)
        previous_digit = digit
        check_previous = True
    return "".join(out)


def _strip_zeros(segments: list[str]) -> list[str]:
    end = len(segments)
    while end > 0 and segments[end - 1] == "0":
        end -= 1
    return segments[:end]


def parse(version: str) -> Segments:
    numbers: list[str] = []
    build: list[str] = []
    for segment in _canonical(version).split("."):
        if build or to_int(segment) is None:
            build.append(segment)
        else:
            numbers.append(segment)
    out: list[int | str] = []
    for segment in (*_strip_zeros(numbers), *_strip_zeros(build)):
        number = to_int(segment)
        out.append(segment if number is None else number)
    return tuple(out)


def compare(a: Segments, b: Segments) -> int:
    for index in range(max(len(a), len(b))):
        left = a[index] if index < len(a) else 0
        right = b[index] if index < len(b) else 0
        if (isinstance(left, int) and isinstance(right, int)) or (
            isinstance(left, str) and isinstance(right, str)
        ):
            if left != right:
                return cmp(left, right)
        else:
            return 1 if isinstance(left, int) else -1
    return 0


ORDERING = Ordering("rubygems", parse, compare)
