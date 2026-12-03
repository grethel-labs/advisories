"""SemVer ordering as osv.dev applies it (npm, Go, crates.io and relatives), and NuGet.

Parsing is lenient: any number of numeric components, an optional leading "v",
and everything after the numbers is treated as the pre-release part.
"""

from __future__ import annotations

from typing import Any

from advisories.versions._base import Ordering, cmp, to_int

_NO_PRERELEASE = (1,)


def _split(version: str) -> tuple[list[int], str]:
    text = version.removeprefix("v")
    components: list[int] = []
    current = ""
    for index, char in enumerate(text):
        if "0" <= char <= "9":
            current += char
            continue
        if current:
            components.append(int(current))
            current = ""
        if char == ".":
            continue
        return components, text[index:]
    if current:
        components.append(int(current))
    return components, ""


def _prerelease_key(build: str) -> tuple[Any, ...]:
    text = build.split("+", 1)[0].removeprefix("-")
    if not text:
        return _NO_PRERELEASE
    identifiers: list[tuple[int, Any]] = []
    for part in text.split("."):
        number = to_int(part)
        identifiers.append((1, part) if number is None else (0, number))
    return (0, tuple(identifiers))


def _parse(version: str, max_components: int, *, lower: bool) -> tuple[Any, ...]:
    components, build = _split(version)
    if len(components) > max_components:
        build += "".join(f".{extra}" for extra in components[max_components:])
        components = components[:max_components]
    while components and components[-1] == 0:
        components.pop()
    return (tuple(components), _prerelease_key(build.lower() if lower else build))


def parse_semver(version: str) -> tuple[Any, ...]:
    return _parse(version, 3, lower=False)


def parse_nuget(version: str) -> tuple[Any, ...]:
    return _parse(version, 4, lower=True)


SEMVER = Ordering("semver", parse_semver, cmp, native=True)
NUGET = Ordering("nuget", parse_nuget, cmp, native=True)
