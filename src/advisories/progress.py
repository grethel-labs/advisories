"""What a running refresh is doing, told to other processes through a small file.

The refresh runs in a process of its own. It writes ``tmp/progress.json`` in
the data directory about once a second; the server reads it for
``GET /v1/status``. The file names the process that wrote it, so that what a
killed refresh left behind is not shown.
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

FILE_NAME = "progress.json"
PHASES = ("download", "import", "index")
Step = Callable[[int, int | None], None]


class Progress:
    """Writes the progress file. One instance per refresh."""

    def __init__(
        self, directory: Path, *, of: int = 0, interval: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:  # fmt: skip
        self._path = directory / FILE_NAME
        self._of = of
        self._interval = interval
        self._clock = clock
        self._written = float("-inf")
        self._state: dict[str, Any] = {}
        self._number = 0

    def next_ecosystem(self, name: str) -> None:
        self._number += 1
        self._state = {"ecosystem": name, "number": self._number, "of": self._of}

    def phase(self, phase: str, unit: str | None = None) -> Step:
        """Begin a phase of the current ecosystem; the result reports ``done`` and ``total``."""
        self._state.update(phase=phase, unit=unit, done=None, total=None)
        self._write()

        def step(done: int, total: int | None) -> None:
            self._state.update(done=done, total=total)
            if self._clock() - self._written >= self._interval or done == total:
                self._write()

        return step

    def _write(self) -> None:
        self._written = self._clock()
        scratch = self._path.with_name(self._path.name + ".new")
        # Progress is a convenience: a full disk must not stop the refresh for it.
        with contextlib.suppress(OSError):
            self._path.parent.mkdir(parents=True, exist_ok=True)
            scratch.write_text(json.dumps({"pid": os.getpid(), **self._state}), "utf-8")
            scratch.replace(self._path)

    def clear(self) -> None:
        with contextlib.suppress(OSError):
            self._path.unlink(missing_ok=True)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True  # it exists and belongs to another user
    return True


def read_progress(directory: Path) -> dict[str, Any] | None:
    """The progress of the refresh that runs now, or None."""
    try:
        state = json.loads((directory / FILE_NAME).read_text("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(state, dict) or state.get("phase") not in PHASES:
        return None
    pid = state.pop("pid", None)
    if not isinstance(pid, int) or pid <= 0 or not _alive(pid):
        return None
    keys = ("ecosystem", "number", "of", "phase", "unit", "done", "total")
    return {key: state.get(key) for key in keys}
