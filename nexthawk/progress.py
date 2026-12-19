"""Live progress reporting for a scan.

A scan against a remote host can take a while, so the user always sees what is
happening. When stdout is a terminal a single status line is rewritten in
place; otherwise each step is printed on its own line so a log stays readable.
"""

from __future__ import annotations

import sys
import time
from typing import Any

_BAR_WIDTH = 22


def supports_spinner(stream: Any = None) -> bool:
    """True when the stream is a terminal that can take carriage returns."""
    stream = stream or sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)())


def format_elapsed(seconds: float) -> str:
    if seconds < 1:
        return f"{int(seconds * 1000)} ms"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, remaining = divmod(int(seconds), 60)
    return f"{minutes}m {remaining:02d}s"


class Progress:
    """Report the phase a scan is in, with a live line on a terminal.

    The scanner calls :meth:`step` around every check module and :meth:`advance`
    for each request, so the user sees movement even when one module is slow.
    """

    def __init__(self, total_steps: int = 5, stream: Any = None, enabled: bool = True) -> None:
        self.stream = stream or sys.stdout
        self.total_steps = max(total_steps, 1)
        self.enabled = enabled
        self.live = enabled and supports_spinner(self.stream)
        self.step_index = 0
        self.requests = 0
        self.found = 0
        self.started = time.monotonic()
        self._last_render = 0.0
        self._closed = False

    # -- lifecycle ---------------------------------------------------------
    def start(self, target: str) -> None:
        if not self.enabled:
            return
        self.started = time.monotonic()
        if self.live:
            self._render("starting", target)
        else:
            self._write(f"[*] scanning {target}")

    def close(self, summary: str = "") -> None:
        if not self.enabled or self._closed:
            return
        self._closed = True
        elapsed = time.monotonic() - self.started
        if self.live:
            self.stream.write("\r" + " " * 78 + "\r")
            self.stream.flush()
        if summary:
            self._write(summary)
        self._write(f"[*] finished in {format_elapsed(elapsed)}")

    # -- reporting ---------------------------------------------------------
    def step(self, title: str) -> None:
        """Mark the start of one phase."""
        if not self.enabled:
            return
        self.step_index = min(self.step_index + 1, self.total_steps)
        if self.live:
            self._render(title)
        else:
            self._write(f"[{self.step_index}/{self.total_steps}] {title}")

    def done(self, title: str, found: int = 0) -> None:
        """Mark a phase as finished and record how many findings it produced."""
        self.found += found
        if not self.enabled:
            return
        if self.live:
            self._render(f"{title} done, {found} finding(s)")
        else:
            suffix = f": {found} finding(s)" if found else ": clean"
            self._write(f"[{self.step_index}/{self.total_steps}] {title}{suffix}")

    def advance(self, count: int = 1) -> None:
        """Record sent requests; redraws the live line at most 20 times a second."""
        self.requests += count
        if not self.live or self._closed:
            return
        now = time.monotonic()
        if now - self._last_render < 0.05:
            return
        self._render(self._current_title)

    def note(self, message: str) -> None:
        if not self.enabled:
            return
        if self.live:
            self._render(message)
        else:
            self._write(f"    {message}")

    # -- internals ---------------------------------------------------------
    _current_title = "working"

    def _render(self, title: str, target: str | None = None) -> None:
        self._current_title = title
        elapsed = time.monotonic() - self.started
        filled = int(_BAR_WIDTH * self.step_index / self.total_steps)
        bar = "#" * filled + "-" * (_BAR_WIDTH - filled)
        text = (
            f"[{bar}] {self.step_index}/{self.total_steps} "
            f"{title[:34]:<34} {self.requests:>4} req  {format_elapsed(elapsed):>7}"
        )
        if target:
            text = text[:78]
        self.stream.write("\r" + text[:78].ljust(78))
        self.stream.flush()
        self._last_render = time.monotonic()

    def _write(self, line: str) -> None:
        self.stream.write(line + "\n")
        self.stream.flush()


class NullProgress(Progress):
    """Progress that reports nothing, used when the caller does not want it."""

    def __init__(self) -> None:
        super().__init__(enabled=False)
