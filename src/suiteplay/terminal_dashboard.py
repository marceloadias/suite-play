"""Update only changed terminal rows in the scanner's live dashboard."""

from __future__ import annotations

from io import StringIO
import threading
from typing import Any

from rich.console import Console


def changed_rows(previous: list[str], current: list[str]) -> list[tuple[int, str]]:
    """Return 1-based row numbers that need repainting, including cleared old rows."""
    return [
        (row + 1, current[row] if row < len(current) else "")
        for row in range(max(len(previous), len(current)))
        if (previous[row] if row < len(previous) else "")
        != (current[row] if row < len(current) else "")
    ]


class StableDashboard:
    """Draw an alternate-screen dashboard without clearing unchanged rows."""

    def __init__(self, console: Console, auto_refresh: bool = True) -> None:
        self.console = console
        self.previous: list[str] = []
        self.size = (console.width, console.height)
        self._renderable: Any = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._auto_refresh = auto_refresh
        self._thread: threading.Thread | None = None

    def __enter__(self) -> StableDashboard:
        if not self.console.set_alt_screen(True):
            raise RuntimeError("Alternate screen is not available in this terminal")
        self.console.show_cursor(False)
        self.console.file.write("\x1b[?7l")  # Avoid wrapping the bottom-right cell into a scroll.
        self.console.file.flush()
        if self._auto_refresh:
            self._thread = threading.Thread(target=self._refresh_loop, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        try:
            with self._lock:
                self.console.file.write("\x1b[?7h")
                self.console.file.flush()
        finally:
            self.console.show_cursor(True)
            self.console.set_alt_screen(False)

    def update(self, renderable: Any) -> None:
        with self._lock:
            self._renderable = renderable
            self._paint(renderable)

    def _refresh_loop(self) -> None:
        while not self._stop.wait(0.25):
            with self._lock:
                if self._renderable is not None:
                    self._paint(self._renderable)

    def _paint(self, renderable: Any) -> None:
        size = (self.console.width, self.console.height)
        if size != self.size:
            self.size = size
            self.previous = []
            self.console.file.write("\x1b[2J")  # One clear only after a terminal resize.

        output = StringIO()
        renderer = Console(
            file=output,
            width=size[0],
            height=size[1],
            force_terminal=True,
            force_interactive=True,
            legacy_windows=False,
            color_system=self.console.color_system,
            no_color=self.console.no_color,
            highlight=False,
            soft_wrap=True,
        )
        renderer.print(renderable)
        rows = output.getvalue().splitlines()[:size[1]]
        updates = changed_rows(self.previous, rows)
        if updates:
            self.console.file.write("".join(
                f"\x1b[{row};1H{content}\x1b[0m\x1b[K" for row, content in updates
            ))
            self.console.file.flush()
        self.previous = rows
