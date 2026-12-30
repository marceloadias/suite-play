"""Small terminal screen updater for interactive CLI scans.

Only changed rows are repainted. The screen is entered once, and resize is
the only event that clears it. This keeps frequent progress events stable.
"""

from __future__ import annotations

from typing import TextIO


class DiffScreen:
    def __init__(self, stream: TextIO) -> None:
        self.stream = stream
        self._lines: list[str] = []
        self._size: tuple[int, int] | None = None

    def __enter__(self) -> "DiffScreen":
        self.stream.write("\x1b[?1049h\x1b[?25l")
        self.stream.flush()
        return self

    def paint(self, lines: list[str], columns: int, rows: int) -> None:
        size = (columns, rows)
        if size != self._size:
            self.stream.write("\x1b[2J")
            self._lines = []
            self._size = size

        visible = lines[: max(0, rows - 1)]
        for index in range(max(len(self._lines), len(visible))):
            current = visible[index] if index < len(visible) else ""
            if index >= len(self._lines) or current != self._lines[index]:
                self.stream.write(f"\x1b[{index + 1};1H\x1b[2K{current}")
        self.stream.flush()
        self._lines = visible

    def __exit__(self, *_exc: object) -> None:
        self.stream.write("\x1b[?25h\x1b[?1049l")
        self.stream.flush()
