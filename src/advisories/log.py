"""Structured logs on standard error.

One JSON object per line (or ``key=value`` text). Events carry counts and
names of ecosystems, never package lists, request bodies or keys; package
names appear only at level ``debug``.
"""

from __future__ import annotations

import json
import logging
import sys
from typing import Any

from advisories.timeutil import now_iso

_LOGGER = logging.getLogger("advisories")
_RESERVED = frozenset(logging.LogRecord("", 0, "", 0, "", None, None).__dict__) | {
    "message",
    "color_message",
}


class _Formatter(logging.Formatter):
    def __init__(self, style: str) -> None:
        super().__init__()
        self._json = style == "json"

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "time": now_iso(),
            "level": record.levelname.lower(),
            "event": record.getMessage(),
        }
        if record.name != "advisories":
            entry["logger"] = record.name
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                entry[key] = value
        if record.exc_info and record.exc_info[1] is not None:
            error = record.exc_info[1]
            entry["error"] = f"{type(error).__name__}: {error}"
        if self._json:
            return json.dumps(entry, default=str, ensure_ascii=False)
        return " ".join(f"{key}={json.dumps(value, default=str)}" for key, value in entry.items())


def setup_logging(level: str = "info", style: str = "json") -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_Formatter(style))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        logger.handlers[:] = []
        logger.propagate = True
    # Requests are logged by the application, with the key name and without the query string.
    logging.getLogger("uvicorn.access").disabled = True
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def event(message: str, /, level: int = logging.INFO, **fields: Any) -> None:
    _LOGGER.log(level, message, extra=fields)


def debug_enabled() -> bool:
    return _LOGGER.isEnabledFor(logging.DEBUG)
