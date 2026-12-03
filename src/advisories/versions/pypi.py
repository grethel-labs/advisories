"""PEP 440 ordering (PyPI), with the pre-PEP-440 "legacy" versions sorted below."""

from __future__ import annotations

import re
from typing import Any

from packaging.version import InvalidVersion as _PackagingInvalid
from packaging.version import Version

from advisories.versions._base import Ordering, cmp

_LEGACY_PARTS = re.compile(r"[0-9]+|[a-z]+|\.|-")
_LEGACY_ALIASES = {"pre": "c", "preview": "c", "-": "final-", "rc": "c", "dev": "@"}


def _legacy_key(version: str) -> str:
    parts: list[str] = []
    for raw in [*_LEGACY_PARTS.findall(version), "final"]:
        if raw == ".":
            continue
        part = _LEGACY_ALIASES.get(raw, raw)
        part = part.zfill(8) if "0" <= part[0] <= "9" else "*" + part
        if part.startswith("*"):
            if part < "*final":
                while parts and parts[-1] == "*final-":
                    parts.pop()
            while parts and parts[-1] == "00000000":
                parts.pop()
        parts.append(part)
    return "".join(parts)


def parse(version: str) -> tuple[int, Any]:
    text = version.lower()
    try:
        return (1, Version(text))
    except _PackagingInvalid:
        return (0, _legacy_key(text))


ORDERING = Ordering("pypi", parse, cmp, native=True)
