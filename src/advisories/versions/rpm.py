"""rpm ordering (Red Hat, Rocky Linux, AlmaLinux, SUSE, openSUSE and relatives)."""

from __future__ import annotations

from advisories.versions._base import Ordering

type Rpm = tuple[str, str, str]


def _is_digit(char: str) -> bool:
    return "0" <= char <= "9"


def _is_letter(char: str) -> bool:
    return "a" <= char <= "z" or "A" <= char <= "Z"


def _skipped(char: str) -> bool:
    return not _is_letter(char) and not _is_digit(char) and char not in "~^"


def _compare_component(a: str, b: str) -> int:
    if not a and b:
        return -1
    if a and not b:
        return 1
    ai = bi = 0
    la, lb = len(a), len(b)
    while True:
        while ai < la and _skipped(a[ai]):
            ai += 1
        while bi < lb and _skipped(b[bi]):
            bi += 1
        a_tilde = ai < la and a[ai] == "~"
        b_tilde = bi < lb and b[bi] == "~"
        if a_tilde and b_tilde:
            ai += 1
            bi += 1
            continue
        if a_tilde:
            return -1
        if b_tilde:
            return 1
        a_caret = ai < la and a[ai] == "^"
        b_caret = bi < lb and b[bi] == "^"
        if a_caret and b_caret:
            ai += 1
            bi += 1
            continue
        if a_caret:
            return 1 if bi == lb else -1
        if b_caret:
            return -1 if ai == la else 1
        if ai == la or bi == lb:
            break
        digits = _is_digit(a[ai])
        wanted = _is_digit if digits else _is_letter
        a_start = ai
        while ai < la and wanted(a[ai]):
            ai += 1
        b_start = bi
        while bi < lb and wanted(b[bi]):
            bi += 1
        a_run, b_run = a[a_start:ai], b[b_start:bi]
        if not b_run:
            return 1 if digits else -1
        if digits:
            a_run, b_run = a_run.lstrip("0"), b_run.lstrip("0")
            if len(a_run) != len(b_run):
                return 1 if len(a_run) > len(b_run) else -1
        if a_run != b_run:
            return 1 if a_run > b_run else -1
    a_left, b_left = la - ai, lb - bi
    if a_left != b_left:
        return 1 if a_left > b_left else -1
    return 0


def parse(version: str) -> Rpm:
    epoch, colon, rest = version.partition(":")
    if not colon or not all(_is_digit(c) for c in epoch):
        rest, epoch = version, ""
    upstream, dash, release = rest.partition("-")
    if dash:
        release = "-" + release
    return (epoch or "0", upstream, release)


def compare(a: Rpm, b: Rpm) -> int:
    for left, right in zip(a, b, strict=True):
        diff = _compare_component(left, right)
        if diff:
            return diff
    return 0


ORDERING = Ordering("rpm", parse, compare)
