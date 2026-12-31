"""Interface de Linha de Comando (CLI) do Suite Play (suiteplay.app).

Execução dividida em etapas com Tabela Fixa + Scanner Abaixo + Tecla ESC:
1. Varre o SO (ou pasta informada) mapeando os arquivos elegíveis (.md, .txt, .yaml, .yml,
   .json, .py, .js, .ts, SKILL.md, AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules...).
2. Exibe a Tabela Fixa no topo com as contagens por tipo e os resultados encontrados em tempo real.
3. Corre o scanner logo abaixo, linha por linha (`nome ... |||||| 100% (0 injection 0 infection)`).
4. Permite parar a qualquer momento com a tecla ESC (ou Ctrl+C).
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import hashlib
import io
import json
import os
import shutil
import signal
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Deque, Dict, List, Optional

from rich.console import Console, Group
from rich import box
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.padding import Padding
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from suiteplay import (
    __app_name__,
    __app_tagline__,
    __author_credit__,
    __domain__,
    __donation_email__,
    __license__,
    __sponsor_url__,
    __version__,
    __website__,
)
from suiteplay.i18n import t
from suiteplay.models import (
    Category,
    FILE_GROUP_ORDER,
    FileScanResult,
    Finding,
    GroupStats,
    RuleDefinition,
    ScanConfig,
    ScanReport,
    Severity,
    create_empty_group_stats,
)
from suiteplay.paths import build_paypal_donation_url, get_system_scan_roots, resolve_downloads_file
from suiteplay.reporter import export_infected_summary_table, export_report_csv, export_report_json
from suiteplay.freezer import FreezerVault
from suiteplay.rule_store import PLUGIN_CONSENT_TOKEN, RuleStore, normalize_link_exception
from suiteplay.scanner import SkillScanner, format_audit_progress_line
from suiteplay.terminal_dashboard import DiffScreen

console = Console(highlight=False, soft_wrap=True)


def _show_update_status(data_dir: Path | None, *, manual: bool) -> int:
    from suiteplay.update_check import RELEASES_PAGE, check_for_update

    status = check_for_update(data_dir, force=manual)
    if status.state == "available":
        console.print(
            f"[yellow]Suite Play {rich_escape(status.latest_version)} is available "
            f"(installed: {rich_escape(status.current_version)}).[/yellow]"
        )
        console.print(f"Release: {RELEASES_PAGE}")
        console.print("Editable install: update the checkout, then run `uv tool install --editable --force '.[mcp]'` there.")
        console.print("GitHub uv tool install: run `uv tool upgrade suite-play`.")
    elif manual:
        if status.state == "current":
            console.print(f"Suite Play {status.current_version} is up to date with the latest stable GitHub Release.")
        else:
            console.print(rich_escape(status.detail))
    return 1 if manual and status.state == "error" else 0


def _configure_windows_stdio() -> None:
    """Evita falha ao imprimir símbolos Unicode em pipes PowerShell com cp1252."""
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        if not stream.isatty() and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _supports_live_terminal() -> bool:
    """Usa animação apenas em terminais com recursos visuais habilitados."""
    return (
        sys.stdout.isatty()
        and os.environ.get("TERM", "").lower() != "dumb"
        and "NO_COLOR" not in os.environ
    )


def _supports_interactive_input() -> bool:
    return bool(sys.stdin and sys.stdin.isatty())


def choose_and_thaw(vault: FreezerVault, ask, confirm, destination: Path | None = None) -> int:
    """Restore one frozen item selected by number in a text terminal."""
    entries = vault.load_entries(only_frozen=True)
    if not entries:
        console.print("The freezer is empty.")
        return 0
    table = Table(title="Frozen items")
    for name in ("#", "ID", "Original file", "Frozen at"):
        table.add_column(name)
    for number, item in enumerate(entries, 1):
        table.add_row(str(number), item.freeze_id, rich_escape(item.original_path), item.frozen_at)
    console.print(table)
    selection = ask("Item number to restore (0 to cancel): ").strip()
    if selection in {"", "0"}:
        return 0
    item = next((entry for number, entry in enumerate(entries, 1) if selection == str(number)), None)
    if item is None:
        console.print("Invalid item number.")
        return 2
    restore_path = destination or Path(item.original_path)
    if not confirm(f"Restore {item.freeze_id} to {restore_path}? [y/N] "):
        return 0
    ok, message = vault.thaw_file(item.freeze_id, destination)
    console.print(rich_escape(message))
    return 0 if ok else 2

SEVERITY_COLORS = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim white",
}


def _start_esc_key_watcher(
    cancel_event: threading.Event,
    stop_watcher: threading.Event,
    on_key: Optional[Callable[[str], None]] = None,
) -> Optional[threading.Thread]:
    """Monitora a tecla ESC (\x1b) de forma não bloqueante e multiplataforma (stdlib pura, sem ctypes)."""
    # On Windows, msvcrt reads the attached console even when stdin is a pipe.
    # Only POSIX requires a TTY file descriptor for cbreak mode.
    if sys.platform != "win32" and (not sys.stdin or not sys.stdin.isatty()):
        return None

    def _watch_windows() -> None:
        try:
            import msvcrt
        except ImportError:
            return
        while not stop_watcher.is_set() and not cancel_event.is_set():
            try:
                if msvcrt.kbhit():
                    ch = msvcrt.getch()
                    if ch == b"\x1b":
                        cancel_event.set()
                        return
                    if ch in (b"\x00", b"\xe0"):
                        key = {
                            b"H": "up", b"P": "down", b"I": "page_up", b"Q": "page_down",
                            b"G": "home", b"O": "end",
                        }.get(msvcrt.getch())
                        if key and on_key:
                            on_key(key)
                    elif ch.lower() == b"o" and on_key:
                        on_key("open")
            except (OSError, ValueError):
                return  # No attached console (for example, a headless CI job).
            time.sleep(0.04)

    def _watch_posix() -> None:
        try:
            import select
            import termios
            import tty
        except ImportError:
            return
        fd = sys.stdin.fileno()
        try:
            old_settings = termios.tcgetattr(fd)
        except Exception:
            return
        try:
            tty.setcbreak(fd)
            while not stop_watcher.is_set() and not cancel_event.is_set():
                rlist, _, _ = select.select([sys.stdin], [], [], 0.05)
                if rlist:
                    ch = sys.stdin.read(1)
                    if ch == "\x1b":
                        following, _, _ = select.select([sys.stdin], [], [], 0.04)
                        if following and sys.stdin.read(1) == "[":
                            sequence = sys.stdin.read(1)
                            if sequence in "56":
                                sys.stdin.read(1)  # trailing ~
                                sequence += "~"
                            key = {
                                "A": "up", "B": "down", "5~": "page_up", "6~": "page_down",
                                "H": "home", "F": "end",
                            }.get(sequence)
                            if key and on_key:
                                on_key(key)
                        else:
                            cancel_event.set()
                            return
                    elif ch.lower() == "o" and on_key:
                        on_key("open")
        except Exception:
            return
        finally:
            try:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
            except Exception:
                pass

    target_fn = _watch_windows if sys.platform == "win32" else _watch_posix
    th = threading.Thread(target=target_fn, name="suiteplay-esc-watcher", daemon=True)
    th.start()
    return th


def _overall_progress_line(done: int, total: int, width: int = 36) -> str:
    if total <= 0:
        return "Mapping files: total not yet known"
    done = max(0, min(done, total))
    percent = round(done * 100 / total)
    filled = round(done * width / total)
    return f"Progress: {'|' * filled}{'.' * (width - filled)} {percent:3d}% ({done}/{total})"


def _mapping_progress_line(found: int, width: int = 36) -> str:
    """Show activity during inventory without claiming a percentage before total is known."""
    pulse_width = min(6, width)
    position = (found // 32) % width
    bar = "".join("|" if (index - position) % width < pulse_width else "." for index in range(width))
    return f"Mapping: |{bar}| {found:,} files found (total unknown)"


def _result_status(result: FileScanResult) -> str:
    if result.is_frozen:
        return "FROZEN"
    if result.has_findings:
        return "ALERT"
    return "OK"


@dataclass
class _DeviceStatus:
    path: Path
    phase: str = "Waiting"
    found: int = 0
    scanned: int = 0
    alerts: int = 0


def _merge_group_stats(reports: List[ScanReport], current: Optional[Dict[str, GroupStats]] = None) -> Dict[str, GroupStats]:
    merged = create_empty_group_stats()
    for stats in [*(report.group_stats for report in reports), *([current] if current is not None else [])]:
        for key, item in stats.items():
            target = merged[key]
            for field in ("found", "scanned", "clean", "alerted", "injections", "infections"):
                setattr(target, field, getattr(target, field) + getattr(item, field))
    return merged


def _combine_device_reports(
    reports: List[ScanReport], targets: List[Path], cancelled: bool, clean_limit: int,
) -> ScanReport:
    files: List[FileScanResult] = []
    omitted = sum(report.omitted_clean_files_count for report in reports)
    retained_clean = 0
    for report in reports:
        for item in report.files:
            if item.has_findings or item.skipped or item.error or clean_limit == 0 or retained_clean < clean_limit:
                files.append(item)
                if not item.has_findings and not item.skipped and not item.error:
                    retained_clean += 1
            else:
                omitted += 1
    return ScanReport(
        started_at=reports[0].started_at,
        finished_at=reports[-1].finished_at,
        targets=[str(path) for path in targets],
        cancelled=cancelled,
        files=files,
        group_stats=_merge_group_stats(reports),
        omitted_clean_files_count=omitted,
    )


def _device_key(path: Path | str) -> str:
    return str(path).rstrip("\\/").casefold()


def _select_devices(available: List[Path], requested: List[str]) -> tuple[List[Path], bool]:
    if not requested:
        return available, True
    by_key = {_device_key(path): path for path in available}
    chosen: List[Path] = []
    seen: set[str] = set()
    for value in requested:
        if value.isdigit() and 1 <= int(value) <= len(available):
            value = str(available[int(value) - 1])
        key = _device_key(value)
        path = by_key.get(key)
        if path is None:
            candidate = Path(value).expanduser()
            try:
                is_mounted = candidate.is_dir() and (
                    candidate.is_mount() or (sys.platform == "win32" and value.startswith("\\\\"))
                )
            except OSError:
                is_mounted = False
            if not is_mounted:
                raise ValueError(f"Device is unavailable or not mounted: {value}")
            path = candidate.resolve()
            key = _device_key(path)
        if key not in seen:
            chosen.append(path)
            seen.add(key)
    return chosen, seen == set(by_key)


def _live_result_line(result: FileScanResult) -> str:
    filename = Path(result.file_path).name
    lines = sorted({finding.line_number for finding in result.findings if finding.line_number is not None})
    if not lines:
        return f"{filename}:?"
    return f"{filename}:{', '.join(str(line) for line in lines)}"


def _build_live_dashboard(
    stage_header: str,
    stats: Dict[str, GroupStats],
    live_findings: Deque[Finding],
    total_findings_count: int,
    rolling_lines: Deque[str],
    active_line: str,
    include_scanner_box: bool = True,
    progress_line: str = "",
    show_findings: bool = True,
    spinner: Spinner | None = None,
    devices: Optional[List[_DeviceStatus]] = None,
    active_device: int = 0,
    render_width: int = 0,
) -> Group:
    """Constrói o layout único em memória constante:
    Topo Fixo (Tabela de Quantidades por Tipo + Tabela de Resultados Encontrados)
    + Parte Inferior (Scanner correndo linha por linha).
    """
    inv_table = Table(
        title=stage_header,
        header_style="bold cyan",
        border_style="bright_black",
        expand=True,
        pad_edge=False,
    )
    compact_devices = bool(devices and 94 <= render_width < 120)
    inv_table.add_column("Type", ratio=4 if not compact_devices else 2, min_width=10 if compact_devices else None)
    inv_table.add_column("Found", justify="right", width=8 if compact_devices else 11)
    inv_table.add_column("Scanned", justify="right", width=8 if compact_devices else 10)
    inv_table.add_column("Clean", justify="right", style="green", width=7 if compact_devices else 8)
    inv_table.add_column("Alerts", justify="right", style="bold red", width=7 if compact_devices else 11)
    inv_table.add_column("Inj / Inf", justify="right", style="yellow", width=9 if compact_devices else 11)

    short_names = {
        "skills_ai": "Skills",
        ".md": "Markdown",
        ".txt": "Text",
        ".yaml/.yml": "YAML",
        ".json": "JSON",
        ".py": "Python",
        ".js/.ts": "JS/TS",
        "outros": "Other",
    }

    tf = ts = tc = ta = tinj = tinf = 0
    for key, _ in FILE_GROUP_ORDER:
        st = stats[key]
        tf += st.found
        ts += st.scanned
        tc += st.clean
        ta += st.alerted
        tinj += st.injections
        tinf += st.infections
        inv_table.add_row(
            short_names.get(key, key),
            str(st.found),
            str(st.scanned),
            str(st.clean),
            str(st.alerted),
            f"{st.injections} / {st.infections}",
        )

    inv_table.add_section()
    inv_table.add_row(
        "[bold]TOTAL[/bold]",
        f"[bold]{tf}[/bold]",
        f"[bold]{ts}[/bold]",
        f"[bold green]{tc}[/bold green]",
        f"[bold red]{ta}[/bold red]",
        f"[bold yellow]{tinj} / {tinf}[/bold yellow]",
    )

    if devices and render_width >= 94:
        side = Table(title="Devices", box=box.SQUARE, expand=True, pad_edge=False, border_style="bright_black")
        if compact_devices:
            side.add_column("Drive", width=7, no_wrap=True, overflow="ellipsis")
            side.add_column("Progress", width=8, no_wrap=True)
            side.add_column("!", justify="right", width=3)
        else:
            side.add_column("Device", ratio=2, no_wrap=True, overflow="ellipsis")
            side.add_column("Progress", ratio=2, no_wrap=True)
            side.add_column("Alerts", justify="right", width=6)
        start = max(0, min(active_device - 4, len(devices) - 8))
        for index, device in enumerate(devices[start:start + 8], start):
            if device.phase == "Scanning" and device.found:
                progress = f"{round(device.scanned * 100 / device.found)}%"
            elif device.phase == "Mapping":
                progress = (
                    f"Map {device.found // 1000}k" if compact_devices and device.found >= 1000
                    else "Map" if compact_devices else f"{device.found} found"
                )
            elif device.phase == "Done":
                progress = "100%"
            else:
                progress = "Queue" if compact_devices and device.phase == "Waiting" else device.phase
            side.add_row(
                ("▶ " if index == active_device else "  ") + str(device.path),
                progress,
                str(device.alerts),
            )
        if len(devices) > start + 8:
            side.add_row("… more", "", "")
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(ratio=3, min_width=62 if compact_devices else 78)
        grid.add_column(ratio=1, min_width=27 if compact_devices else 34)
        grid.add_row(inv_table, side)
        renderables: List[object] = [grid]
    else:
        renderables = [inv_table]
    if progress_line:
        renderables.append(Text(progress_line, style="bold cyan"))

    # Tabela Fixa de Resultados (aparece e cresce no topo à medida que algo é encontrado!)
    if live_findings and show_findings:
        res_table = Table(
            title=f"⚠ Findings so far ({total_findings_count} indicators — showing latest {len(live_findings)})",
            header_style="bold red",
            border_style="red",
            expand=True,
            pad_edge=False,
        )
        res_table.add_column("File", style="bold", ratio=2)
        res_table.add_column("Line", justify="right", width=6)
        res_table.add_column("Type", width=10)
        res_table.add_column("Severity", width=11)
        res_table.add_column("Rule", width=11)
        res_table.add_column("Snippet", ratio=4)

        for fn in live_findings:
            sev_style = SEVERITY_COLORS.get(fn.severity, "white")
            kind = "INJECTION" if fn.category == Category.PROMPT_INJECTION else "INFECTION"
            res_table.add_row(
                rich_escape(Path(fn.file_path).name),
                str(fn.line_number or "-"),
                kind,
                f"[{sev_style}]{t('severity.' + fn.severity.value)}[/{sev_style}]",
                rich_escape(fn.rule_id),
                rich_escape(fn.snippet[:64]),
            )
        renderables.append(res_table)

    if include_scanner_box:
        log_lines = [""] * max(0, (rolling_lines.maxlen or 0) - len(rolling_lines)) + list(rolling_lines)
        scan_body: object = Text.from_markup("\n".join(log_lines))
        if active_line:
            if spinner is not None:
                spinner.text = Text(active_line, style="bold cyan")
                scan_body = Group(scan_body, spinner)
            else:
                scan_body = Group(scan_body, Text(active_line, style="bold cyan"))
        renderables.append(
            Panel(
                scan_body,
                title="File mapping" if "[Stage 1/2]" in stage_header else "Line by line scanner",
                border_style="green",
                padding=(0, 1),
            )
        )
    return Group(Padding(Group(*renderables), (0, 2, 0, 0)))


class _InteractiveScanView:
    """Fixed terminal inventory with a scrollable alert list and active file."""

    _SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, stream, scope: str, stats: Dict[str, GroupStats]) -> None:
        self.stream = stream
        self.scope = scope
        self.stats = stats
        self.stage = 1
        self.mapped = 0
        self.scanned = 0
        self.active = "Mapping files"
        self._file_progress: tuple[str, int, int, int] | None = None
        self.alerts: List[FileScanResult] = []
        self.devices: List[_DeviceStatus] = []
        self.active_device = 0
        self.selected = -1
        self._screen = DiffScreen(stream)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._ticker: threading.Thread | None = None
        self._last_paint = 0.0
        self._frame = 0
        self._closed = False

    def __enter__(self) -> "_InteractiveScanView":
        self._screen.__enter__()
        self.paint(force=True)

        def tick() -> None:
            while not self._stop.wait(0.2):
                self.paint(force=True)

        self._ticker = threading.Thread(target=tick, name="suiteplay-dashboard", daemon=True)
        self._ticker.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._ticker is not None:
            self._ticker.join(timeout=1)
        with self._lock:
            self._closed = True
            self._screen.__exit__(*_exc)

    def on_discovery(self, count: int, stats: Dict[str, GroupStats], path: str) -> None:
        with self._lock:
            self.mapped = count
            self.stats = stats
            self.active = f"Mapping: {path}"
            self._file_progress = None
        self.paint()

    def set_devices(self, paths: List[Path]) -> None:
        with self._lock:
            self.devices = [_DeviceStatus(path) for path in paths]

    def on_device_start(self, index: int) -> None:
        with self._lock:
            self.active_device = index
            self.devices[index].phase = "Mapping"
            self.stage = 1
            self.active = f"Mapping device: {self.devices[index].path}"
            self._file_progress = None
        self.paint(force=True)

    def on_device_mapping(self, count: int) -> None:
        with self._lock:
            self.devices[self.active_device].found = count
        self.paint()

    def on_device_result(self, result: FileScanResult) -> None:
        with self._lock:
            device = self.devices[self.active_device]
            device.phase = "Scanning"
            device.scanned += 1
            device.alerts += int(result.has_findings)
        self.paint()

    def on_device_done(self, cancelled: bool) -> None:
        with self._lock:
            self.devices[self.active_device].phase = "Stopped" if cancelled else "Done"
        self.paint(force=True)

    def update_stats(self, stats: Dict[str, GroupStats]) -> None:
        with self._lock:
            self.stats = stats
        self.paint()

    def on_file_progress(self, path: str, percent: int, injections: int, infections: int) -> None:
        with self._lock:
            self.stage = 2
            if self.devices:
                self.devices[self.active_device].phase = "Scanning"
            self._file_progress = (path, percent, injections, infections)
        self.paint()

    def _current_activity(self, width: int) -> str:
        if self._file_progress is None:
            return self.active
        path, percent, injections, infections = self._file_progress
        pct = max(0, min(100, int(percent)))
        suffix_width = len(f" {pct:3d}% ({injections} injection {infections} infection)")
        available = max(1, width - suffix_width - len(" ... "))
        name_width = min(36, max(4, available - 1))
        bar_width = max(1, available - name_width)
        return format_audit_progress_line(
            path, pct, injections, infections,
            bar_width=bar_width, name_width=name_width,
        )

    def on_result(self, result: FileScanResult, scanned: int, show_alert: bool = True) -> None:
        with self._lock:
            self.stage = 2
            self.scanned = scanned
            if result.has_findings and show_alert:
                self.alerts.append(result)
                if self.selected < 0 or self.selected == len(self.alerts) - 2:
                    self.selected = len(self.alerts) - 1
        self.paint()

    def on_key(self, key: str) -> None:
        with self._lock:
            if self._closed or not self.alerts:
                return
            page = max(1, shutil.get_terminal_size((100, 30)).lines - 23)
            if key == "up":
                self.selected = max(0, self.selected - 1)
            elif key == "down":
                self.selected = min(len(self.alerts) - 1, self.selected + 1)
            elif key == "page_up":
                self.selected = max(0, self.selected - page)
            elif key == "page_down":
                self.selected = min(len(self.alerts) - 1, self.selected + page)
            elif key == "home":
                self.selected = 0
            elif key == "end":
                self.selected = len(self.alerts) - 1
            elif key == "open":
                folder = Path(self.alerts[self.selected].file_path).absolute().parent
                try:
                    if sys.platform == "win32":
                        os.startfile(str(folder))
                    else:
                        webbrowser.open(folder.as_uri())
                except OSError:
                    pass
            else:
                return
        self.paint(force=True)

    def _render_lines(self, columns: int, rows: int) -> List[str]:
        output = io.StringIO()
        renderer = Console(
            file=output, width=max(1, columns - 1), height=rows,
            color_system=console.color_system or "standard",
            force_terminal=True, force_interactive=True, legacy_windows=False,
            highlight=False, _environ={"TERM": "xterm"},
        )
        header = f"Suite Play v{__version__} — [Stage {self.stage}/2] {self.scope}"
        if len(header) > columns - 8:
            header = header[: max(0, columns - 11)] + "..."
        if self.devices:
            device = self.devices[self.active_device]
            progress = (
                _mapping_progress_line(device.found, width=20) if self.stage == 1
                else _overall_progress_line(device.scanned, device.found, width=20)
            )
            progress = f"Device {self.active_device + 1}/{len(self.devices)} | {progress}"
        else:
            progress = (
                _mapping_progress_line(self.mapped, width=20) if self.stage == 1
                else _overall_progress_line(self.scanned, self.mapped, width=20)
            )
        if rows < 16:
            selected = self.alerts[self.selected].file_path if self.selected >= 0 else "No alerts"
            renderer.print(Padding(Group(
                Text(f"Suite Play | Stage {self.stage}/2", no_wrap=True),
                Text(progress, no_wrap=True, overflow="ellipsis"),
                Text(f"Alerts: {len(self.alerts)} | {selected}", no_wrap=True, overflow="ellipsis"),
                Text(f"{self._SPINNER[self._frame % len(self._SPINNER)]} {self._current_activity(columns - 6)}", no_wrap=True, overflow="ellipsis"),
            ), (0, 2, 0, 0)), end="")
            return output.getvalue().splitlines()
        compact = columns < 94 or rows < 24
        inventory = _build_live_dashboard(
            header, self.stats, collections.deque(), 0, collections.deque(), "",
            include_scanner_box=False, progress_line=progress, show_findings=False,
            devices=self.devices, active_device=self.active_device, render_width=columns,
        ) if not compact else Padding(
            Panel(
                Text(f"{header}\n{progress}\nScanned: {self.scanned}  Alerts: {len(self.alerts)}", no_wrap=True, overflow="ellipsis"),
                title="Suite Play", border_style="cyan",
            ), (0, 2, 0, 0),
        )
        visible_rows = max(1, min(8, rows - (8 if compact else 22)))
        start = max(0, min(self.selected - visible_rows + 1, len(self.alerts) - visible_rows))
        alert_body = Text(no_wrap=True, overflow="ellipsis")
        for slot in range(visible_rows):
            index = start + slot
            if slot:
                alert_body.append("\n")
            if index >= len(self.alerts):
                alert_body.append(" ")
                continue
            item = self.alerts[index]
            alert_body.append("▶ " if index == self.selected else "  ", style="bold cyan" if index == self.selected else "")
            folder_url = Path(item.file_path).absolute().parent.as_uri()
            alert_body.append(_live_result_line(item), style=f"bold red link {folder_url}")
        alert_title = (
            f"Alerts {len(self.alerts)} ({start + 1 if self.alerts else 0}-{min(start + visible_rows, len(self.alerts))}) "
            "| ↑/↓ PgUp/PgDn: scroll | O: open folder | Esc: stop"
        )
        activity = Text(f"{self._SPINNER[self._frame % len(self._SPINNER)]} {self._current_activity(columns - 9)}", style="bold cyan", no_wrap=True, overflow="ellipsis")
        renderer.print(Group(
            inventory,
            Padding(Panel(alert_body, title=alert_title, border_style="red", padding=(0, 1)), (0, 2, 0, 0)),
            Padding(Panel(activity, title="Current file", border_style="green", padding=(0, 1)), (0, 2, 0, 0)),
        ), end="")
        return output.getvalue().splitlines()

    def paint(self, force: bool = False) -> None:
        with self._lock:
            if self._closed:
                return
            now = time.monotonic()
            if not force and now - self._last_paint < 0.15:
                return
            size = shutil.get_terminal_size((100, 30))
            self._frame += 1
            self._screen.paint(self._render_lines(size.columns, size.lines), size.columns, size.lines)
            self._last_paint = now


def cmd_scan(
    args: argparse.Namespace,
    report_callback: Optional[Callable[[ScanReport], None]] = None,
    prompt_save_table: bool = True,
) -> int:
    if args.list_devices:
        console.print("Available scan devices:")
        for number, root in enumerate(get_system_scan_roots(), 1):
            console.print(f"{number}. {rich_escape(str(root))}")
        return 0
    if args.devices and args.targets:
        console.print("[red]Use --device with --full-system, without file or directory targets.[/red]")
        return 2
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)

    enable_plugins = bool(args.enable_plugins)
    consent_token = ""
    if enable_plugins:
        if args.plugin_consent != PLUGIN_CONSENT_TOKEN:
            console.print(
                f"[bold red]Blocked:[/bold red] Plugins require `--plugin-consent {PLUGIN_CONSENT_TOKEN}`."
            )
            return 2
        consent_token = args.plugin_consent

    # Se nenhum alvo for passado na CLI, inicia automaticamente varrendo o SO do usuário!
    full_system = bool(args.full_system) or bool(args.devices) or not bool(args.targets)
    if not full_system and not store.is_full_os_baseline_completed()[0]:
        console.print("[yellow]🔒 Suite Play safety rule: complete `suiteplay scan --full-system` before scanning individual files or folders.[/yellow]")
        return 2
    max_bytes = int(args.max_size_mb * 1024 * 1024) if args.max_size_mb and args.max_size_mb > 0 else 0

    config = ScanConfig(
        include_subfolders=True if full_system else (not args.no_recursive),
        ignore_default_dirs=not args.no_ignore_dirs,
        max_file_size_bytes=max_bytes,
        max_depth=max(40, args.max_depth) if full_system else max(0, args.max_depth),
        full_system_mode=full_system,
        auto_freeze_suspicious=not args.no_freeze,
        scan_prompt_injection=not args.no_prompt_injection,
        enable_python_plugins=enable_plugins,
        plugin_confirmation_token=consent_token,
    )

    scanner = SkillScanner(rule_store=store, config=config)
    cancel_event = threading.Event()
    stop_esc_watcher = threading.Event()

    original_sigint = signal.getsignal(signal.SIGINT)

    def _handle_sigint(signum, frame):  # type: ignore[no-untyped-def]
        cancel_event.set()

    signal.signal(signal.SIGINT, _handle_sigint)

    full_baseline_scope = False
    if full_system:
        all_roots = get_system_scan_roots()
        try:
            valid_targets, full_baseline_scope = _select_devices(all_roots, args.devices)
        except ValueError as exc:
            console.print(f"[red]{rich_escape(str(exc))}[/red]")
            signal.signal(signal.SIGINT, original_sigint)
            return 2
        config.separate_device_roots = {str(path) for path in all_roots}
        scope_desc = "Devices (" + ", ".join(str(r) for r in valid_targets) + ") [sequential scan]"
    else:
        targets = [Path(p).expanduser() for p in (args.targets or [])]
        for m in [str(p) for p in targets if not p.exists()]:
            console.print(f"[yellow]! Skipped (not found):[/yellow] {rich_escape(m)}")
        valid_targets = [p for p in targets if p.exists()]
        if not valid_targets:
            console.print("[bold red]Error:[/bold red] No valid path found.")
            signal.signal(signal.SIGINT, original_sigint)
            return 2
        scope_desc = " ".join(str(p) for p in valid_targets)

    progress_log = Path(args.progress_log).expanduser() if args.progress_log else None
    if progress_log is not None:
        try:
            with progress_log.open("a", encoding="utf-8") as log:
                log.write(json.dumps({"event": "start", "scope": scope_desc}, ensure_ascii=False) + "\n")
        except OSError as exc:
            console.print(f"[bold red]Progress log error:[/bold red] {rich_escape(str(exc))}")
            signal.signal(signal.SIGINT, original_sigint)
            return 2

    def _log_progress(event: str, **fields: object) -> None:
        nonlocal progress_log
        if progress_log is None:
            return
        try:
            with progress_log.open("a", encoding="utf-8") as log:
                log.write(json.dumps({"event": event, **fields}, ensure_ascii=False) + "\n")
        except OSError as exc:
            console.print(f"[yellow]Progress logging stopped:[/yellow] {rich_escape(str(exc))}")
            progress_log = None

    last_logged_at = 0.0

    def _log_mapping(count: int) -> None:
        nonlocal last_logged_at
        now = time.monotonic()
        if count == 1 or now - last_logged_at >= 2:
            _log_progress("mapping", found=count)
            last_logged_at = now

    def _log_result(done: int, total: int) -> None:
        nonlocal last_logged_at
        now = time.monotonic()
        current_done = device_scanned if full_system else done
        current_total = device_found if full_system else total
        if now - last_logged_at >= 2 or current_done == current_total:
            fields: Dict[str, object] = {}
            if full_system:
                fields = {"device": str(valid_targets[current_device_index]), "device_index": current_device_index + 1,
                          "device_count": len(valid_targets), "overall_done": done}
            _log_progress("scan", done=current_done, total=current_total,
                          percent=round(current_done * 100 / current_total) if current_total else 0, **fields)
            last_logged_at = now

    sev_filter = args.severity.lower() if args.severity else "all"
    cat_filter = args.category.lower() if args.category else "all"
    name_filter = args.filter_name.lower() if args.filter_name else ""

    mapped_count = 0
    scanned_count = 0
    current_device_index = 0
    device_found = 0
    device_scanned = 0
    terminal_size = shutil.get_terminal_size((100, 30))
    interactive_view = (
        _InteractiveScanView(sys.stdout, scope_desc, create_empty_group_stats())
        if _supports_live_terminal() and terminal_size.columns >= 94 and terminal_size.lines >= 24
        else None
    )
    if interactive_view is not None and full_system:
        interactive_view.set_devices(valid_targets)

    def _device_progress() -> str:
        return (
            f"Device {current_device_index + 1}/{len(valid_targets)} "
            f"{valid_targets[current_device_index]} | "
            + _overall_progress_line(device_scanned, device_found, width=20)
        )

    # Pipes and small terminals retain plain append-only output.
    stage2_printed = False
    last_discovery_notice = 0.0
    last_scan_notice = 0.0

    def _on_fprog_plain(fpath: str, pct: int, _inj: int, _inf: int) -> None:
        nonlocal last_scan_notice, stage2_printed
        if interactive_view is not None:
            interactive_view.on_file_progress(fpath, pct, _inj, _inf)
            return
        if not stage2_printed:
            stage2_printed = True
            console.print(f"→ [Stage 2/2] {mapped_count} files found. Scanning line by line:")
        now = time.monotonic()
        if now - last_scan_notice >= 5:
            filename = Path(fpath).name
            if len(filename) > 18:
                filename = "..." + filename[-15:]
            progress = _device_progress() if full_system else _overall_progress_line(scanned_count, mapped_count, width=20)
            line = f"{progress} | {filename} {pct}%"
            console.print(Text(line, style="bold cyan", no_wrap=True, overflow="ellipsis"))
            last_scan_notice = now

    def _on_ffin_plain(res: FileScanResult) -> None:
        nonlocal stage2_printed, scanned_count, last_scan_notice
        scanned_count += 1
        _log_result(scanned_count, mapped_count)
        if interactive_view is not None:
            interactive_view.on_result(
                res, scanned_count,
                show_alert=not name_filter or name_filter in res.file_path.lower(),
            )
            return
        if not stage2_printed:
            stage2_printed = True
            found_label = "file found" if mapped_count == 1 else "files found"
            console.print(f"→ [Stage 2/2] {mapped_count} {found_label}. Scanning line by line:")
        if res.skipped or res.error:
            return
        if (not name_filter or name_filter in res.file_path.lower()) and res.has_findings:
            console.print(f"[bold red]→ {rich_escape(_live_result_line(res))}[/bold red]")
        now = time.monotonic()
        if now - last_scan_notice >= 5 or (device_scanned == device_found if full_system else scanned_count == mapped_count):
            console.print(_device_progress() if full_system else _overall_progress_line(scanned_count, mapped_count))
            last_scan_notice = now

    def _on_disc_plain(_c: int, _g_stats: Dict[str, GroupStats], _l: str) -> None:
        nonlocal last_discovery_notice, mapped_count
        mapped_count = _c
        _log_mapping(_c)
        if interactive_view is not None:
            interactive_view.on_discovery(_c, _g_stats, _l)
            return
        now = time.monotonic()
        if _c == 1 or now - last_discovery_notice >= 5:
            console.print(_mapping_progress_line(device_found if full_system else _c))
            last_discovery_notice = now

    with interactive_view if interactive_view is not None else contextlib.nullcontext():
        esc_watcher = _start_esc_key_watcher(
            cancel_event, stop_esc_watcher,
            interactive_view.on_key if interactive_view is not None else None,
        )
        if interactive_view is None:
            console.print(f"→ [Stage 1/2] Mapping files: {rich_escape(scope_desc)}")
        try:
            if full_system:
                device_reports: List[ScanReport] = []
                retained_clean_total = 0
                for index, root in enumerate(valid_targets):
                    current_device_index = index
                    device_found = 0
                    device_scanned = 0
                    current_stats = create_empty_group_stats()
                    completed_stats = _merge_group_stats(device_reports)
                    live_stats = _merge_group_stats(device_reports)
                    completed_found = sum(item.found for item in completed_stats.values())

                    def update_live_stats(stats: Dict[str, GroupStats]) -> None:
                        for key, item in stats.items():
                            target = live_stats[key]
                            base = completed_stats[key]
                            for field in ("found", "scanned", "clean", "alerted", "injections", "infections"):
                                setattr(target, field, getattr(base, field) + getattr(item, field))

                    if interactive_view is not None:
                        interactive_view.on_device_start(index)
                    else:
                        console.print(f"→ [Device {index + 1}/{len(valid_targets)}] {rich_escape(str(root))}")

                    def on_device_discovery(count: int, stats: Dict[str, GroupStats], path: str) -> None:
                        nonlocal device_found, current_stats
                        device_found = count
                        current_stats = stats
                        update_live_stats(stats)
                        _on_disc_plain(completed_found + count, live_stats, path)
                        if interactive_view is not None:
                            interactive_view.on_device_mapping(count)

                    def on_device_result(result: FileScanResult) -> None:
                        nonlocal device_scanned
                        device_scanned += 1
                        if interactive_view is not None:
                            update_live_stats(current_stats)
                            interactive_view.update_stats(live_stats)
                            interactive_view.on_device_result(result)
                        _on_ffin_plain(result)

                    part = scanner.scan_targets(
                        targets=[root], cancel_event=cancel_event,
                        live_result_callback=on_device_result,
                        file_progress_callback=_on_fprog_plain,
                        discovery_callback=on_device_discovery,
                    )
                    if config.compact_clean_limit > 0:
                        retained: List[FileScanResult] = []
                        for item in part.files:
                            clean = not item.has_findings and not item.skipped and not item.error
                            if clean and retained_clean_total >= config.compact_clean_limit:
                                part.omitted_clean_files_count += 1
                            else:
                                retained.append(item)
                                retained_clean_total += int(clean)
                        part.files = retained
                    device_reports.append(part)
                    _log_progress(
                        "device_summary", device=str(root), found=sum(item.found for item in part.group_stats.values()),
                        processed=device_scanned, alerts=len(part.files_with_alerts), cancelled=part.cancelled,
                    )
                    mapped_count = sum(sum(item.found for item in r.group_stats.values()) for r in device_reports)
                    if interactive_view is not None:
                        interactive_view.update_stats(_merge_group_stats(device_reports))
                        interactive_view.on_device_done(part.cancelled)
                    if part.cancelled or cancel_event.is_set():
                        break
                report = _combine_device_reports(
                    device_reports, valid_targets,
                    cancel_event.is_set() or len(device_reports) < len(valid_targets),
                    config.compact_clean_limit,
                )
            else:
                report = scanner.scan_targets(
                    targets=valid_targets,
                    cancel_event=cancel_event,
                    live_result_callback=_on_ffin_plain,
                    file_progress_callback=_on_fprog_plain,
                    discovery_callback=_on_disc_plain,
                )
        finally:
            stop_esc_watcher.set()
            if esc_watcher is not None:
                esc_watcher.join(timeout=0.3)
    if report.cancelled:
        console.print(f"Progress: stopped after {scanned_count} of {mapped_count} mapped files in scanned devices")
    else:
        console.print(_overall_progress_line(scanned_count, mapped_count))
    # Exibe a tabela consolidada dos tipos encontrados
    console.print(
        _build_live_dashboard(
            f"Suite Play v{__version__} — Inventory and Results",
            report.group_stats,
            collections.deque(report.all_findings[:8]),
            len(report.all_findings),
            collections.deque(),
            "",
            include_scanner_box=False,
        )
    )

    _log_progress("summary", cancelled=report.cancelled, examined=report.total_examined_count,
                  clean=report.total_clean_count, alerts=len(report.files_with_alerts),
                  frozen=sum(item.is_frozen for item in report.files_with_alerts))
    for found in report.files_with_alerts:
        _log_progress("found", path=found.file_path, status=_result_status(found),
                      injection=found.injection_count, infection=found.infection_count)
    signal.signal(signal.SIGINT, original_sigint)
    if full_system and full_baseline_scope and not report.cancelled and report.total_examined_count > 0:
        store.mark_full_os_baseline_completed()
    if report_callback is not None:
        report_callback(report)

    if report.cancelled:
        console.print(f"[bold yellow]! {t('scan.cancelled')}[/bold yellow]")

    total_inj = sum(v.injections for v in report.group_stats.values())
    total_inf = sum(v.infections for v in report.group_stats.values())

    console.print(
        f"\n[bold]Summary:[/bold] {report.total_examined_count} scanned | "
        f"[bright_green]{report.total_clean_count} clean[/bright_green] | "
        f"[bold red]{len(report.files_with_alerts)} with alerts[/bold red] "
        f"({total_inj} injection, {total_inf} infection)"
    )
    console.print("[dim]Heuristic notice: findings require human review and are not definitive proof of infection.[/dim]")

    if report.files_with_alerts:
        summary = Table(title="Consolidated suspicious and frozen items", expand=True)
        for header in ("Original file", "Status", "Injection", "Infection", "Max severity", "Rules"):
            summary.add_column(header)
        for item in report.files_with_alerts:
            summary.add_row(rich_escape(item.file_path), "FROZEN" if item.is_frozen else "ALERT",
                            str(item.injection_count), str(item.infection_count),
                            item.highest_severity.value if item.highest_severity else "-",
                            rich_escape(", ".join(sorted({f.rule_id for f in item.findings}))))
        console.print(Padding(summary, (0, 2, 0, 0)))

    for af in report.files_with_alerts:
        if name_filter and name_filter not in af.file_path.lower():
            continue
        filtered_findings = [
            fn
            for fn in af.findings
            if (sev_filter == "all" or fn.severity.value == sev_filter)
            and (cat_filter == "all" or fn.category.value == cat_filter)
        ]
        if not filtered_findings:
            continue

        console.print(
            f"\n[bold red]⚠ {rich_escape(af.file_path)}[/bold red] "
            f"([yellow]{af.injection_count} injection, {af.infection_count} infection[/yellow]):"
        )
        for fn in filtered_findings:
            sev_style = SEVERITY_COLORS.get(fn.severity, "white")
            kind = "INJECTION" if fn.category == Category.PROMPT_INJECTION else "INFECTION"
            console.print(
                f"  [{sev_style}][L{fn.line_number or '-'} | {fn.rule_id} | {kind} | {t('severity.' + fn.severity.value)}][/{sev_style}] "
                f"{rich_escape(fn.rule_name)}\n"
                f"    [dim]Snippet:[/dim] {rich_escape(fn.snippet)}\n"
                f"    [dim]Review:[/dim] {rich_escape(fn.guidance)}"
            )

    export_failed = False
    if args.json:
        ok, msg = export_report_json(report, Path(args.json).expanduser(), overwrite=True)
        console.print(f"[{'green' if ok else 'red'}]{rich_escape(msg)}[/{'green' if ok else 'red'}]")
        export_failed |= not ok

    if args.csv:
        ok, msg = export_report_csv(report, Path(args.csv).expanduser(), overwrite=True)
        console.print(f"[{'green' if ok else 'red'}]{rich_escape(msg)}[/{'green' if ok else 'red'}]")
        export_failed |= not ok

    table_path = args.save_table
    if prompt_save_table and report.files_with_alerts and not table_path and not args.csv and not args.json and sys.stdin.isatty():
        try:
            if input("Save the short findings list now? [y/N] ").strip().lower() in {"y", "yes"}:
                default_path = resolve_downloads_file("", "suiteplay_table.csv")
                entered_path = input(f"CSV path (blank = {default_path}): ").strip().strip('"')
                table_path = str(resolve_downloads_file(entered_path, "suiteplay_table.csv"))
        except (EOFError, KeyboardInterrupt):
            pass
    if table_path:
        ok, msg = export_infected_summary_table(report, Path(table_path).expanduser(), overwrite=False)
        console.print(f"[{'green' if ok else 'red'}]{rich_escape(msg)}[/{'green' if ok else 'red'}]")
        export_failed |= not ok

    console.print(f"[dim]{__author_credit__} • {__website__}[/dim]")
    if export_failed:
        return 2
    return 1 if (args.fail_on_alerts and len(report.files_with_alerts) > 0) else 0


def _import_links_with_feedback(
    store: RuleStore, source: Path, overwrite: bool = False, source_label: Optional[str] = None,
) -> tuple[int, int]:
    console.print(f"Loading link list: {rich_escape(str(source))}")
    preview: list[str] = []
    last_notice = 0.0
    is_live = _supports_live_terminal()

    with console.status("Reading and validating links...") as status:
        def on_progress(done: int, total: int, added: int, skipped: int,
                        indicator: str, accepted: bool) -> None:
            nonlocal last_notice
            if accepted and len(preview) < 20:
                preview.append(indicator)
            now = time.monotonic()
            if done == 1 or done == total or (not is_live and done % 100 == 0) or now - last_notice >= 1:
                message = f"Loading links {done}/{total} | included {added} | skipped {skipped}"
                if is_live:
                    status.update(message)
                else:
                    console.print(message)
                last_notice = now

        added, skipped, messages = store.import_rules_from_file(
            source, overwrite_existing=overwrite, default_source_label=source_label,
            progress_callback=on_progress,
        )

    if preview:
        console.print(f"Included links (showing {len(preview)} of {added}):")
        for indicator in preview:
            console.print(f"  + {rich_escape(json.dumps(indicator, ensure_ascii=False))}")
    for message in [m for m in messages if not m.startswith("[OK]")][:10]:
        console.print(rich_escape(message))
    if skipped > 10:
        console.print(f"... {skipped - 10} more skipped items. Use `suiteplay blacklist list` to review the saved list.")
    console.print(f"Import complete: {added} included, {skipped} skipped.")
    return added, skipped


def cmd_rules(args: argparse.Namespace) -> int:
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)
    sub = args.rules_action

    if sub == "list":
        rules = store.get_all_rules(only_enabled=False)
        table = Table(
            title=f"Rules and Detection Sources ({len(rules)}) — {store.data_dir}",
            header_style="bold cyan",
        )
        table.add_column("Enabled")
        table.add_column("Code", style="bold")
        table.add_column("Type")
        table.add_column("Severity")
        table.add_column("Source")
        table.add_column("Name")
        for r in rules:
            table.add_row(
                "Yes" if r.enabled else "No",
                r.id,
                r.entry_type,
                t(f"severity.{r.severity.value}"),
                "Built in" if r.is_builtin else r.source,
                r.name,
            )
        console.print(table)
        return 0

    if sub == "add":
        cat = Category.SUSPICIOUS_LINKS if args.type in {"domain", "url"} else Category.CUSTOM
        rule = RuleDefinition(
            id=args.id,
            name=args.name or args.id,
            description=args.description,
            severity=Severity(args.severity),
            category=cat,
            guidance=args.notes or "Review the snippet matched by this custom rule.",
            pattern=args.pattern,
            entry_type=args.type,
            notes=args.notes,
            source=args.source,
            is_builtin=False,
        )
        ok, msg = store.add_or_update_custom_rule(rule, overwrite=args.overwrite)
        console.print(f"[{'green' if ok else 'red'}]{rich_escape(msg)}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    if sub == "toggle":
        ok, msg = store.toggle_rule(args.id)
        console.print(f"[{'green' if ok else 'red'}]{rich_escape(msg)}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    if sub == "remove":
        ok, msg = store.remove_custom_rule(args.id)
        console.print(f"[{'green' if ok else 'red'}]{rich_escape(msg)}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    if sub == "import":
        added, skipped = _import_links_with_feedback(
            store, Path(args.file).expanduser(), overwrite=args.overwrite, source_label=args.source,
        )
        return 0 if added > 0 or skipped == 0 else 1

    if sub == "export":
        dest = Path(args.file).expanduser()
        ok, msg = store.export_custom_rules(dest, fmt=args.format, overwrite=args.overwrite)
        console.print(f"[{'green' if ok else 'red'}]{rich_escape(msg)}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    if sub == "plugins":
        plugins = store.list_available_plugins()
        console.print(f"[bold]Local plugins directory:[/bold] {store.plugins_dir}")
        if not plugins:
            console.print("No `.py` scripts found in the plugins directory.")
            return 0
        for p in plugins:
            status = "[green]APPROVED[/green]" if p["approved"] else "[yellow]BLOCKED (default)[/yellow]"
            console.print(f"- {p['name']} | {status} | SHA-256: {p['sha256']}")
        return 0

    if sub == "approve-plugin":
        ok, msg = store.approve_plugin(args.filename, args.consent)
        console.print(f"[{'green' if ok else 'red'}]{rich_escape(msg)}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    return 0


def cmd_about(args: argparse.Namespace) -> int:
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)
    settings = store.load_settings()
    paypal_url = build_paypal_donation_url(settings.get("paypal_official_donation_url", ""))

    info = (
        f"[bold green]{__app_name__} v{__version__}[/bold green] — [italic]{__app_tagline__}[/italic]\n"
        f"[bold]{__author_credit__}[/bold]\n\n"
        f"• Official site: {__website__}\n"
        f"• License: {__license__}\n"
        f"• Local data directory: {store.data_dir}\n"
        f"• Operation: Local offline scanning without running scanned files.\n"
        f"• GitHub Sponsors: {__sponsor_url__}\n"
        f"• PayPal donation ({__donation_email__}):\n  {paypal_url}"
    )
    console.print(Panel(info, title=f"About {__app_name__}", border_style="green"))
    if args.open_sponsor:
        webbrowser.open(__sponsor_url__)
    return 0


def cmd_exceptions(args: argparse.Namespace) -> int:
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)
    if args.exceptions_action == "list":
        table = Table(title="Link exceptions (exact scope)")
        for name in ("ID", "Type", "Domain or URL", "Reason"):
            table.add_column(name)
        for item in store.load_exceptions():
            table.add_row(item["id"], item["kind"], rich_escape(item["value"]), rich_escape(item["reason"]))
        console.print(table)
        return 0
    if args.exceptions_action == "add":
        ok, message = store.add_exception(args.kind, args.value, args.reason)
    else:
        ok, message = store.remove_exception(args.id)
    console.print(rich_escape(message))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="suiteplay",
        description=f"{__app_name__} ({__domain__}) — {__app_tagline__}. {__author_credit__}",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument("--data-dir", help="Override the local data and rules directory.")
    parser.add_argument("--progress-log", help="Write scan counts and final alerted items to a JSONL log.")

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("menu", help="Open the text command menu.")
    subparsers.add_parser("mcp", help="Start the local MCP server over stdio (audit only).")
    update_parser = subparsers.add_parser("update", help="Check GitHub Releases for a newer version (no installation).")
    update_parser.add_subparsers(dest="update_action", required=True).add_parser(
        "check", help="Check for a newer stable GitHub Release now."
    )

    watch_parser = subparsers.add_parser("watch", help="Automatically monitor new files in downloads and skills directories.")
    watch_sub = watch_parser.add_subparsers(dest="watch_action", required=True)
    for action in ("list", "status", "stop"):
        watch_sub.add_parser(action)
    for action in ("add", "remove"):
        watch_sub.add_parser(action).add_argument("path", help="Directory to monitor.")
    watch_run = watch_sub.add_parser("run", help="Monitor continuously until Ctrl+C or watch stop.")
    watch_run.add_argument("--interval", type=float, default=5.0, help="Seconds between checks (default: 5).")
    watch_run.add_argument("--freeze", action="store_true", help="Freeze only when the heuristic recommends it.")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan in stages (inventory, then line by line scanning).",
    )
    scan_parser.add_argument(
        "targets",
        nargs="*",
        help="Files or directories to scan (omit to scan the operating system).",
    )
    scan_parser.add_argument(
        "--full-system",
        action="store_true",
        help="Scan all detected devices sequentially (may take longer).",
    )
    scan_parser.add_argument("--list-devices", action="store_true", help="List detected mounted devices without scanning.")
    scan_parser.add_argument("--device", dest="devices", action="append", default=[], help="Mounted device path or number from --list-devices; repeat to select several. A partial scan does not complete the OS baseline.")
    scan_parser.add_argument("--no-recursive", action="store_true", help="Do not include subdirectories.")
    scan_parser.add_argument(
        "--no-ignore-dirs",
        action="store_true",
        help="Include normally ignored directories (.git, node_modules, .venv, __pycache__).",
    )
    scan_parser.add_argument(
        "--max-size-mb",
        type=float,
        default=0.0,
        help="Optional size limit in MB (default: 0 = no limit).",
    )
    scan_parser.add_argument(
        "--max-depth",
        type=int,
        default=25,
        help="Maximum directory depth (default: 25).",
    )
    scan_parser.add_argument(
        "--loader-delay-ms",
        type=int,
        default=0,
        help="Compatibility delay (0 = native maximum speed).",
    )
    scan_parser.add_argument(
        "--severity",
        choices=["info", "low", "medium", "high"],
        help="Filter displayed alerts by severity.",
    )
    scan_parser.add_argument(
        "--category",
        choices=[c.value for c in Category],
        help="Filter displayed alerts by category.",
    )
    scan_parser.add_argument("--filter-name", help="Filter results by file name or path.")
    scan_parser.add_argument("--json", help="Export a local JSON report.")
    scan_parser.add_argument("--csv", help="Export a local CSV report.")
    scan_parser.add_argument("--save-table", help="Save a simple findings list (file path and line) as CSV, JSON, Markdown, or TXT.")
    scan_parser.add_argument("--no-freeze", action="store_true", help="Audit only; do not neutralize or move suspicious files.")
    scan_parser.add_argument("--no-prompt-injection", action="store_true", help="Skip prompt injection rules for this scan.")
    scan_parser.add_argument(
        "--fail-on-alerts",
        action="store_true",
        help="Return exit code 1 if any file has alerts.",
    )
    scan_parser.add_argument(
        "--enable-plugins",
        action="store_true",
        help="Enable previously approved Python plugins (off by default).",
    )
    scan_parser.add_argument(
        "--plugin-consent",
        default="",
        help=f"Explicit token required with --enable-plugins ({PLUGIN_CONSENT_TOKEN}).",
    )

    blacklist_parser = subparsers.add_parser("blacklist", help="Manage and check blocked links or domains.")
    blacklist_sub = blacklist_parser.add_subparsers(dest="blacklist_action", required=True)
    blacklist_list = blacklist_sub.add_parser("list", help="List saved domains and URLs (50 by default).")
    blacklist_list.add_argument("--limit", type=int, default=50, help="Number to show (default: 50).")
    blacklist_list.add_argument("--all", action="store_true", help="Show all entries.")
    blacklist_sub.add_parser("add", help="Add a domain or HTTP(S) URL.").add_argument("indicator")
    blacklist_sub.add_parser("remove", help="Remove by ID, domain, or URL.").add_argument("indicator")
    blacklist_sub.add_parser("check", help="Return code 1 if a file or folder contains a listed item.").add_argument("path")
    blacklist_sub.add_parser("import", help="Import links and domains from CSV, JSON, MD, TXT, or YAML.").add_argument("file")

    freezer_parser = subparsers.add_parser("freezer", help="List or restore items in the local freezer.")
    freezer_sub = freezer_parser.add_subparsers(dest="freezer_action", required=True)
    freezer_sub.add_parser("list", help="List frozen items.")
    thaw_parser = freezer_sub.add_parser("thaw", help="Choose an item to restore, or provide its ID.")
    thaw_parser.add_argument("id", nargs="?", help="FRZ-... ID shown by freezer list (optional in an interactive terminal).")
    thaw_parser.add_argument("--to", help="Alternate restore destination.")

    rules_parser = subparsers.add_parser("rules", help="Manage link lists and custom rules.")
    rules_sub = rules_parser.add_subparsers(dest="rules_action", required=True)

    rules_sub.add_parser("list", help="List all built in and custom rules.")

    add_p = rules_sub.add_parser("add", help="Add a domain, URL, or custom rule.")
    add_p.add_argument("--id", required=True, help="Unique rule code (e.g., USR-001).")
    add_p.add_argument("--name", help="Descriptive rule name.")
    add_p.add_argument(
        "--type",
        choices=["domain", "url"],
        default="domain",
        help="Pattern type (default: domain).",
    )
    add_p.add_argument("--pattern", required=True, help="Domain, URL, text, or regular expression.")
    add_p.add_argument(
        "--severity",
        choices=["info", "low", "medium", "high"],
        default="medium",
        help="Alert severity (default: medium).",
    )
    add_p.add_argument(
        "--description",
        default="Custom item registered locally.",
        help="Reason for detection.",
    )
    add_p.add_argument("--notes", default="", help="Review notes and guidance.")
    add_p.add_argument("--source", default="Local user", help="Rule or list source.")
    add_p.add_argument("--overwrite", action="store_true", help="Allow updating an existing code.")

    tog_p = rules_sub.add_parser("toggle", help="Enable or disable a rule by code.")
    tog_p.add_argument("id", help="Rule code (e.g., SP-LNK-003 or USR-001).")

    rem_p = rules_sub.add_parser("remove", help="Remove a custom rule by code.")
    rem_p.add_argument("id", help="Custom rule code.")

    imp_p = rules_sub.add_parser(
        "import",
        help="Load suspicious link or domain indicators from CSV, MD, TXT, JSON, or YAML.",
    )
    imp_p.add_argument("file", help="Local file path (.csv, .md, .txt, .json, .yaml).")
    imp_p.add_argument("--source", help="Link source label.")
    imp_p.add_argument("--overwrite", action="store_true", help="Allow replacing duplicate IDs.")

    exp_p = rules_sub.add_parser("export", help="Export links and custom rules to JSON, CSV, TXT, or MD.")
    exp_p.add_argument("file", help="Destination file path.")
    exp_p.add_argument(
        "--format",
        choices=["json", "csv", "txt", "md"],
        default="json",
        help="Export format (json, csv, txt, or md).",
    )
    exp_p.add_argument("--overwrite", action="store_true", help="Allow replacing an existing file.")

    rules_sub.add_parser("plugins", help="List local Python plugins without running them.")

    exceptions_parser = subparsers.add_parser("exceptions", help="Manage exact exceptions for link alerts.")
    exceptions_sub = exceptions_parser.add_subparsers(dest="exceptions_action", required=True)
    exceptions_sub.add_parser("list", help="List allowed domains and URLs.")
    exception_add = exceptions_sub.add_parser("add", help="Add an exact domain or URL exception.")
    exception_add.add_argument("kind", choices=["domain", "url"])
    exception_add.add_argument("value")
    exception_add.add_argument("--reason", default="", help="Documented reason for the false positive.")
    exception_remove = exceptions_sub.add_parser("remove", help="Remove an exception by ID.")
    exception_remove.add_argument("id")

    app_plg = rules_sub.add_parser("approve-plugin", help="Explicitly approve a local Python plugin by SHA-256.")
    app_plg.add_argument("filename", help="Name of the .py file in the plugins directory.")
    app_plg.add_argument("--consent", required=True, help=f"Enter '{PLUGIN_CONSENT_TOKEN}'.")

    about_parser = subparsers.add_parser("about", help="Show project, license, and donation information.")
    about_parser.add_argument(
        "--open-sponsor", "--open-donate",
        action="store_true",
        dest="open_sponsor",
        help="Open the official GitHub Sponsors page in a browser.",
    )

    return parser


def cmd_blacklist(args: argparse.Namespace) -> int:
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)
    if args.blacklist_action == "import":
        added, skipped = _import_links_with_feedback(store, Path(args.file).expanduser())
        return 0 if added > 0 or skipped == 0 else 2

    console.print("Loading blacklist...")
    with console.status("Reading local links..."):
        rules = [rule for rule in store.get_all_rules() if not rule.is_builtin and rule.category == Category.SUSPICIOUS_LINKS]
    if args.blacklist_action == "list":
        if args.limit < 1:
            console.print("[red]--limit must be at least 1.[/red]")
            return 2
        shown = rules if args.all else rules[:args.limit]
        console.print(f"Blacklist: {len(rules)} total, showing {len(shown)}.")
        table = Table(title="Blacklist local")
        for column in ("ID", "Type", "Indicator", "Enabled"):
            table.add_column(column)
        for rule in shown:
            table.add_row(rule.id, rule.entry_type, rich_escape(rule.pattern), "yes" if rule.enabled else "no")
        console.print(table)
        if len(shown) < len(rules):
            console.print("Use `suiteplay blacklist list --all` to show every item.")
        return 0

    if args.blacklist_action == "add":
        kind = "url" if "://" in args.indicator else "domain"
        normalized = normalize_link_exception(kind, args.indicator)
        if normalized is None:
            console.print("[red]Use a valid domain or HTTP(S) URL without wildcards.[/red]")
            return 2
        for rule in rules:
            if rule.entry_type == kind and rule.pattern == normalized:
                console.print(f"Already listed as {rule.id}.")
                return 0
        digest = hashlib.sha256(f"{kind}:{normalized}".encode("utf-8")).hexdigest()[:12].upper()
        rule = RuleDefinition(
            id=f"USR-LNK-{digest}", name=f"Blocked {kind}",
            description="Listed locally as a suspicious link indicator.",
            severity=Severity.MEDIUM, category=Category.SUSPICIOUS_LINKS,
            guidance="Review the link and its context before using this file.",
            pattern=normalized, entry_type=kind, source="Local blacklist", is_builtin=False,
        )
        ok, message = store.add_or_update_custom_rule(rule)
        console.print(rich_escape(message))
        return 0 if ok else 2

    if args.blacklist_action == "remove":
        selected = next((rule for rule in rules if rule.id == args.indicator), None)
        if selected is None:
            kind = "url" if "://" in args.indicator else "domain"
            normalized = normalize_link_exception(kind, args.indicator)
            selected = next((rule for rule in rules if rule.entry_type == kind and rule.pattern == normalized), None)
        if selected is None:
            console.print("[yellow]Indicator not found in the local blacklist.[/yellow]")
            return 2
        ok, message = store.remove_custom_rule(selected.id)
        console.print(rich_escape(message))
        return 0 if ok else 2

    if not store.is_full_os_baseline_completed()[0]:
        console.print("[yellow]Complete `suiteplay scan --full-system` before checking individual files.[/yellow]")
        return 2
    target = Path(args.path).expanduser()
    if target.is_symlink() or not target.exists():
        console.print("[red]Target does not exist or is a symbolic link.[/red]")
        return 2
    active_ids = {rule.id for rule in rules if rule.enabled}
    report = SkillScanner(rule_store=store, config=ScanConfig(auto_freeze_suspicious=False)).scan_targets([target])
    matches = [(item, finding) for item in report.files_with_alerts for finding in item.findings
               if finding.rule_id in active_ids]
    for item, finding in matches:
        console.print(f"[bold red]BLOCKED[/bold red] {rich_escape(item.file_path)}:{finding.line_number or '-'} "
                      f"({rich_escape(finding.rule_id)})")
    console.print(f"Checked {report.total_examined_count} file(s); {len(matches)} blacklist match(es).")
    return 1 if matches else 0


def cmd_watch(args: argparse.Namespace) -> int:
    from suiteplay.watcher import WatchManager

    manager = WatchManager(RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None))
    action = args.watch_action
    if action == "list":
        paths = manager.paths()
        console.print(f"Watching {len(paths)} director{'y' if len(paths) == 1 else 'ies'}:")
        for path in paths:
            console.print(rich_escape(str(path)))
        return 0
    if action == "status":
        console.print(f"Watcher: {'running' if manager.is_running() else 'stopped'}")
        console.print(f"Events: {rich_escape(str(manager.events_file))}")
        return 0
    if action == "add":
        ok, message = manager.add_path(args.path)
    elif action == "remove":
        ok, message = manager.remove_path(args.path)
    elif action == "stop":
        ok, message = manager.stop()
    else:
        if not 0.2 <= args.interval <= 3600:
            console.print("[red]Interval must be between 0.2 and 3600 seconds.[/red]")
            return 2
        def on_result(result: FileScanResult) -> None:
            if result.has_findings:
                color = "bold red"
                console.print(f"[{color}]{_result_status(result)}: {rich_escape(result.file_path)}[/{color}]")
        try:
            console.print("Watching new or changed files. Press Ctrl+C to stop.")
            return manager.run(args.interval, args.freeze, on_result)
        except RuntimeError as exc:
            console.print(f"[red]{rich_escape(str(exc))}[/red]")
            return 2
    console.print(rich_escape(message))
    return 0 if ok else 2


def main(argv: Optional[List[str]] = None) -> int:
    _configure_windows_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    update_data_dir = Path(args.data_dir) if args.data_dir else None
    if args.command == "update":
        return _show_update_status(update_data_dir, manual=True)
    if (args.command != "mcp" and sys.stdout.isatty()
            and os.environ.get("SUITEPLAY_DISABLE_UPDATE_CHECK") != "1"):
        _show_update_status(update_data_dir, manual=False)

    if args.command in (None, "menu"):
        if args.command is None and not sys.stdin.isatty():
            parser.print_help()
            return 0
        from suiteplay.menu import run_menu

        return run_menu(Path(args.data_dir) if args.data_dir else None,
                        Path(args.progress_log) if args.progress_log else None)

    if args.command == "scan":
        return cmd_scan(args)

    if args.command == "blacklist":
        return cmd_blacklist(args)

    if args.command == "watch":
        return cmd_watch(args)

    if args.command == "mcp":
        try:
            from suiteplay.mcp_server import create_mcp_server
            create_mcp_server(data_dir=Path(args.data_dir) if args.data_dir else None).run(transport="stdio")
        except ModuleNotFoundError as exc:
            if exc.name == "mcp" or (exc.name and exc.name.startswith("mcp.")):
                print("Install the MCP integration with `pip install 'suite-play[mcp]'`.", file=sys.stderr)
                return 2
            raise
        return 0

    if args.command == "rules":
        return cmd_rules(args)

    if args.command == "exceptions":
        return cmd_exceptions(args)

    if args.command == "freezer":
        vault = FreezerVault(data_dir=Path(args.data_dir) if args.data_dir else None)
        if args.freezer_action == "list":
            table = Table(title="Suite Play Freezer")
            for name in ("ID", "Original file", "SHA-256", "Frozen at"):
                table.add_column(name)
            for item in vault.load_entries(only_frozen=True):
                table.add_row(item.freeze_id, rich_escape(item.original_path), item.sha256, item.frozen_at)
            console.print(table)
            return 0
        if args.id is None:
            if not _supports_interactive_input():
                console.print("An item ID is required without an interactive terminal. Run 'suiteplay freezer list' first.")
                return 2
            try:
                return choose_and_thaw(
                    vault, input,
                    lambda prompt: input(prompt).strip().lower() in {"y", "yes"},
                    Path(args.to).expanduser() if args.to else None,
                )
            except (EOFError, KeyboardInterrupt):
                return 0
        ok, msg = vault.thaw_file(args.id, Path(args.to).expanduser() if args.to else None)
        console.print(rich_escape(msg))
        return 0 if ok else 2

    if args.command == "about":
        return cmd_about(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
