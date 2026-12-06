"""pacman ordering (Arch Linux): ``alpm_pkg_vercmp`` of libalpm.

``epoch:version-release``; each part is compared with libalpm's own ``rpmvercmp``,
which, unlike rpm's, knows neither ``~`` nor ``^`` and counts the length of the
separators between segments (pacman's ``lib/libalpm/version.c``).
"""

from __future__ import annotations

from advisories.versions._base import Ordering

type Alpm = tuple[str, str, str | None]


def _alnum(char: str) -> bool:
    return "0" <= char <= "9" or "a" <= char <= "z" or "A" <= char <= "Z"


def _digit(char: str) -> bool:
    return "0" <= char <= "9"


def _alpha(char: str) -> bool:
    return "a" <= char <= "z" or "A" <= char <= "Z"


def vercmp(a: str, b: str) -> int:
    """libalpm's ``rpmvercmp`` for one part of a version."""
    if a == b:
        return 0
    one = two = 0
    la, lb = len(a), len(b)
    while one < la and two < lb:
        start1, start2 = one, two
        while one < la and not _alnum(a[one]):
            one += 1
        while two < lb and not _alnum(b[two]):
            two += 1
        if one == la or two == lb:
            break
        # A longer run of separators is the newer version.
        if one - start1 != two - start2:
            return -1 if one - start1 < two - start2 else 1
        numeric = _digit(a[one])
        wanted = _digit if numeric else _alpha
        end1, end2 = one, two
        while end1 < la and wanted(a[end1]):
            end1 += 1
        while end2 < lb and wanted(b[end2]):
            end2 += 1
        first, second = a[one:end1], b[two:end2]
        if not first:
            return -1  # cannot happen: the segment starts with its own kind
        if not second:
            # A number against letters: the number is newer.
            return 1 if numeric else -1
        if numeric:
            first, second = first.lstrip("0"), second.lstrip("0")
            if len(first) != len(second):
                return 1 if len(first) > len(second) else -1
        if first != second:
            return 1 if first > second else -1
        one, two = end1, end2
    rest1, rest2 = a[one:], b[two:]
    if not rest1 and not rest2:
        return 0
    # What is left decides: letters are older (1.0a < 1.0), anything else newer.
    if (not rest1 and not _alpha(rest2[0])) or (rest1 and _alpha(rest1[0])):
        return -1
    return 1


def parse(version: str) -> Alpm:
    """``epoch:version-release``: the epoch "0" when not given, no release without a dash."""
    position = 0
    while position < len(version) and _digit(version[position]):
        position += 1
    dash = version.rfind("-", position)
    if position < len(version) and version[position] == ":":
        epoch, rest_start = version[:position] or "0", position + 1
    else:
        epoch, rest_start = "0", 0
    if dash >= 0:
        return (epoch, version[rest_start:dash], version[dash + 1 :])
    return (epoch, version[rest_start:], None)


def compare(a: Alpm, b: Alpm) -> int:
    found = vercmp(a[0], b[0]) or vercmp(a[1], b[1])
    if found or a[2] is None or b[2] is None:
        return found
    return vercmp(a[2], b[2])


ORDERING = Ordering("alpm", parse, compare)
