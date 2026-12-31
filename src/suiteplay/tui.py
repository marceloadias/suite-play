"""Janela multiplataforma interativa (TUI) do Suite Play (suiteplay.app).

Arquitetura em Tela Única (Economia de Memória e Zero "Ir e Vir"):
1. Etapa 1: Mapeia no SO (ou pasta) os arquivos (.md, .txt, .yaml, .yml, .json, .py, .js, .ts, SKILL.md, AGENTS.md, .cursorrules...).
2. Topo Fixo: Tabela de quantidade por tipo + Tabela de resultados encontrados atualizada em tempo real.
3. Parte Inferior: Scanner correndo linha por linha (`nome ... |||||| 100% (0 injection 0 infection)`).
4. Tecla ESC (priority=True): Para a varredura imediatamente a qualquer momento.
"""

from __future__ import annotations

import shlex
import threading
import time
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from rich.markup import escape as rich_escape
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.coordinate import Coordinate
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    DirectoryTree,
    Header,
    Input,
    Label,
    Markdown,
    RichLog,
    Collapsible,
    Select,
    Static,
    TabbedContent,
    TabPane,
)

from suiteplay import (
    __app_name__,
    __app_tagline__,
    __author_credit__,
    __domain__,
    __donation_email__,
    __license__,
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
from suiteplay.paths import build_paypal_donation_url, get_system_scan_roots
from suiteplay.reporter import export_infected_summary_table, export_report_csv, export_report_json
from suiteplay.freezer import FreezerVault
from suiteplay.rule_store import RuleStore
from suiteplay.scanner import SkillScanner, format_audit_progress_line


def parse_target_input(raw_text: str) -> List[Path]:
    text = raw_text.strip()
    if not text:
        return []
    direct = Path(text.strip('"').strip("'")).expanduser()
    if direct.exists():
        return [direct]

    parts: List[str] = []
    if ";" in text:
        parts = [p.strip().strip('"').strip("'") for p in text.split(";") if p.strip()]
    else:
        try:
            parts = shlex.split(text, posix=False)
            parts = [p.strip('"').strip("'") for p in parts if p.strip()]
        except ValueError:
            parts = [text.strip('"').strip("'")]

    return [Path(p).expanduser() for p in parts if p]


class PathPickerModal(ModalScreen[Optional[Path]]):
    """Seletor multiplataforma enxuto para Pasta ou Arquivo."""

    CSS = """
    PathPickerModal { align: center middle; }
    #picker-dialog {
        width: 85%;
        height: 82%;
        border: thick $primary;
        background: #0b0e11;
        padding: 1 2;
    }
    #picker-tree { height: 1fr; border: solid #1f2937; margin: 1 0; }
    #picker-selected { margin-bottom: 1; }
    #picker-buttons { height: auto; align-horizontal: right; }
    #picker-buttons Button { margin-left: 1; }
    """

    def __init__(self, select_directory: bool = True, start_dir: Optional[Path] = None) -> None:
        super().__init__()
        self.select_directory = select_directory
        self.start_dir = (start_dir or Path.cwd()).resolve()
        self.selected_path: Optional[Path] = self.start_dir if select_directory else None

    def compose(self) -> ComposeResult:
        title = "Choose Folder" if self.select_directory else "Choose File"
        with Vertical(id="picker-dialog"):
            yield Label(f"[b]{title}[/b]")
            yield Input(value=str(self.start_dir), id="picker-root-input")
            yield DirectoryTree(str(self.start_dir), id="picker-tree")
            yield Label(f"Selected: {self.selected_path or '(select an item)'}", id="picker-selected")
            with Horizontal(id="picker-buttons"):
                yield Button("Up (..)", id="btn-picker-up")
                yield Button("Cancel", id="btn-picker-cancel", variant="warning")
                yield Button("Confirm", id="btn-picker-confirm", variant="success")

    @on(DirectoryTree.DirectorySelected, "#picker-tree")
    def handle_dir_selected(self, event: DirectoryTree.DirectorySelected) -> None:
        if self.select_directory:
            self.selected_path = Path(event.path)
            self.query_one("#picker-selected", Label).update(f"Folder: {self.selected_path}")

    @on(DirectoryTree.FileSelected, "#picker-tree")
    def handle_file_selected(self, event: DirectoryTree.FileSelected) -> None:
        fpath = Path(event.path)
        self.selected_path = fpath.parent if self.select_directory else fpath
        self.query_one("#picker-selected", Label).update(f"Selected: {self.selected_path}")

    @on(Button.Pressed, "#btn-picker-up")
    def handle_up(self) -> None:
        parent = self.start_dir.parent
        if parent != self.start_dir:
            self.start_dir = parent
            self.query_one("#picker-tree", DirectoryTree).path = str(self.start_dir)
            self.query_one("#picker-root-input", Input).value = str(self.start_dir)
            if self.select_directory:
                self.selected_path = self.start_dir

    @on(Input.Submitted, "#picker-root-input")
    def handle_root_submitted(self, event: Input.Submitted) -> None:
        candidate = Path(event.value.strip().strip('"')).expanduser()
        if candidate.exists():
            if candidate.is_dir():
                self.start_dir = candidate.resolve()
                self.query_one("#picker-tree", DirectoryTree).path = str(self.start_dir)
                if self.select_directory:
                    self.selected_path = self.start_dir
            elif candidate.is_file() and not self.select_directory:
                self.dismiss(candidate.resolve())

    @on(Button.Pressed, "#btn-picker-cancel")
    def handle_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-picker-confirm")
    def handle_confirm(self) -> None:
        raw_typed = self.query_one("#picker-root-input", Input).value.strip().strip('"')
        if self.selected_path is None and raw_typed:
            candidate = Path(raw_typed).expanduser()
            if candidate.exists():
                self.selected_path = candidate.resolve()
        self.dismiss(self.selected_path)


class ConfirmOverwriteModal(ModalScreen[bool]):
    """Confirmação enxuta."""

    CSS = """
    ConfirmOverwriteModal { align: center middle; }
    #confirm-box {
        width: 74;
        height: auto;
        border: thick $warning;
        background: #0b0e11;
        padding: 1 2;
    }
    #confirm-actions { margin-top: 1; height: auto; align-horizontal: right; }
    #confirm-actions Button { margin-left: 1; }
    """

    def __init__(self, message: str) -> None:
        super().__init__()
        self.message = message

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm-box"):
            yield Label("[b]Confirmation[/b]")
            yield Static(self.message)
            with Horizontal(id="confirm-actions"):
                yield Button("Cancel", id="btn-confirm-no")
                yield Button("Confirm", id="btn-confirm-yes", variant="warning")

    @on(Button.Pressed, "#btn-confirm-no")
    def on_no(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#btn-confirm-yes")
    def on_yes(self) -> None:
        self.dismiss(True)


class SuitePlayApp(App[None]):
    """Janela principal do Suite Play: Tabela Fixa no Topo + Scanner Linha por Linha Abaixo."""

    TITLE = f"{__app_name__} v{__version__}"
    SUB_TITLE = f"{__app_tagline__} • {__domain__}"

    # priority=True garante que ESC pare o scanner mesmo se o foco estiver em um Input ou Tabela!
    BINDINGS = [
        Binding("escape", "cancel_scan", "Stop Scan", priority=True),
        Binding("ctrl+c", "cancel_scan", "Stop Scan", priority=True),
        Binding("f5", "start_scan", "Scan Selection"),
        Binding("f6", "start_full_system_scan", "Scan System"),
        Binding("ctrl+q", "quit", "Exit"),
    ]

    CSS = """
    Screen { background: #090b0e; color: #e5e7eb; }
    #scan-controls {
        height: auto;
        border: solid #1f2937;
        background: #0d1117;
        padding: 0 1;
        margin: 0 1;
    }
    .row { height: auto; margin: 0; align-vertical: middle; }
    .row Button { margin-right: 1; }
    #target-input { width: 1fr; margin-right: 1; }
    .small-input { width: 10; margin-right: 1; }

    /* TOPO FIXO: Inventário do SO (esquerda) + Resultados ao Vivo (direita) */
    #top-fixed-split {
        height: 2fr;
        min-height: 4;
        margin: 0 1;
    }
    #inventory-panel {
        width: 44%;
        height: 1fr;
        border: solid #1f2937;
        background: #0b0f16;
        margin-right: 1;
    }
    #inventory-table {
        height: 1fr;
        background: #0b0f16;
    }
    #findings-panel {
        width: 56%;
        height: 1fr;
        border: solid #7f1d1d;
        background: #0b0f16;
    }
    #filter-bar { height: auto; padding: 0 1; background: #0d1117; }
    #filter-bar Select { width: 22; margin-right: 1; }
    #filter-name-input { width: 1fr; }
    #alerts-table {
        height: 3fr;
        background: #050608;
    }
    #summary-table { height: 2fr; background: #10151d; }
    #finding-detail-bar {
        height: 3;
        background: #111827;
        color: #f3f4f6;
        padding: 0 1;
        border-top: solid #1f2937;
    }

    /* PARTE INFERIOR: Scanner correndo linha por linha */
    #bottom-scanner-box {
        height: 3fr;
        min-height: 4;
        margin: 0 1;
        background: #050608;
        border: round #1f2937;
        padding: 0 1;
    }
    #live-current-line {
        height: 1;
        background: #0b131e;
        color: #22d3ee;
        padding: 0 1;
    }
    #live-audit-log {
        height: 1fr;
        background: #050608;
        color: #10b981;
    }

    #rules-container { height: 1fr; padding: 0 1; }
    #rules-table { height: 45%; border: solid #1f2937; margin-bottom: 1; }
    #rule-form { height: 55%; border: solid #1f2937; padding: 1; }
    #about-scroll { height: 1fr; padding: 1 2; }
    #paypal-box { height: auto; border: solid #10b981; padding: 1 2; margin-top: 1; }
    #app-footer-bar {
        dock: bottom;
        height: 1;
        background: #0d1117;
        color: #9ca3af;
        padding: 0 2;
    }
    #scan-options { height: auto; }
    """

    def __init__(self, initial_target: Optional[str] = None, data_dir: Optional[Path] = None) -> None:
        super().__init__()
        self.rule_store = RuleStore(data_dir=data_dir)
        self.freezer_vault = FreezerVault(data_dir=self.rule_store.data_dir)
        self.initial_target = initial_target or str(Path.cwd())
        self.current_report: Optional[ScanReport] = None
        self._cancel_event = threading.Event()
        self._scanning = False
        self._last_scan_full_system = False
        self._all_live_findings: List[Finding] = []
        self._displayed_findings: List[Finding] = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)

        with TabbedContent(id="main-tabs"):
            # ABA 1: TELA UNIFICADA (TABELA FIXA ACIMA + SCANNER ABAIXO)
            with TabPane("Scanner", id="tab-scan"):
                with Vertical(id="scan-controls"):
                    with Horizontal(classes="row"):
                        yield Input(
                            value=self.initial_target,
                            placeholder="Leave blank to scan the system, or enter a file or folder...",
                            id="target-input",
                        )
                        yield Button("Folder", id="btn-pick-folder", variant="primary")
                        yield Button("File", id="btn-pick-file")
                    with Horizontal(classes="row"):
                        yield Button("F5 Scan Selection", id="btn-start-scan", variant="success")
                        yield Button("F6 Scan System", id="btn-full-system-scan", variant="warning")
                        yield Button("Stop Scan", id="btn-cancel-scan", variant="error", disabled=True)
                        yield Checkbox("Auto Freeze", value=True, id="chk-auto-freeze")
                    with Horizontal(classes="row"):
                        yield Checkbox("Scan Prompt Injection", value=True, id="chk-prompt-injection")
                    with Collapsible(title="Options and export", collapsed=True, id="scan-options"):
                        with Horizontal(classes="row"):
                            yield Checkbox("Subfolders", value=True, id="chk-subfolders")
                            yield Checkbox("Ignore .git/node_modules/.venv", value=True, id="chk-ignore-dirs")
                            yield Label("MB (0=all):")
                            yield Input(value="0", id="inp-max-mb", classes="small-input")
                            yield Label("Max depth:")
                            yield Input(value="25", id="inp-max-depth", classes="small-input")
                        with Horizontal(classes="row"):
                            yield Button("JSON", id="btn-export-json", disabled=True)
                            yield Button("CSV", id="btn-export-csv", disabled=True)
                            yield Button("Table CSV", id="btn-table-csv", disabled=True)
                            yield Button("Table JSON", id="btn-table-json", disabled=True)
                            yield Button("Table MD", id="btn-table-md", disabled=True)
                            yield Button("Table TXT", id="btn-table-txt", disabled=True)

                # TOPO FIXO: Inventário por tipo + Resultados aparecendo em tempo real
                with Horizontal(id="top-fixed-split"):
                    with Vertical(id="inventory-panel"):
                        yield DataTable(id="inventory-table", cursor_type="row")
                    with Vertical(id="findings-panel"):
                        with Horizontal(id="filter-bar"):
                            yield Select(
                                [
                                    ("Severity: All", "all"),
                                    ("High", Severity.HIGH.value),
                                    ("Medium", Severity.MEDIUM.value),
                                    ("Low", Severity.LOW.value),
                                    ("Info", Severity.INFO.value),
                                ],
                                value="all",
                                allow_blank=False,
                                id="sel-filter-severity",
                            )
                            yield Select(
                                [
                                    ("Category: All", "all"),
                                    ("Suspicious Links", Category.SUSPICIOUS_LINKS.value),
                                    ("Prompt Injection", Category.PROMPT_INJECTION.value),
                                    ("Credentials/.env", Category.CREDENTIAL_ACCESS.value),
                                    ("Execution/Download", Category.COMMAND_EXECUTION.value),
                                    ("Obfuscation", Category.OBFUSCATION.value),
                                    ("Sensitive Paths", Category.SENSITIVE_REFS.value),
                                    ("Custom", Category.CUSTOM.value),
                                ],
                                value="all",
                                allow_blank=False,
                                id="sel-filter-category",
                            )
                            yield Input(placeholder="Filter findings by file...", id="filter-name-input")
                        yield DataTable(id="alerts-table", cursor_type="row")
                        yield DataTable(id="summary-table", cursor_type="row")
                        yield Static(
                            "Heuristic findings require human review (select an alert above to see its snippet).",
                            id="finding-detail-bar",
                        )

                # ABAIXO: Scanner correndo linha por linha (memória limitada a 250 linhas visíveis)
                with Vertical(id="bottom-scanner-box"):
                    yield RichLog(
                        id="live-audit-log",
                        max_lines=250,
                        wrap=False,
                        highlight=False,
                        markup=True,
                    )
                    yield Static(
                        "$ ready — F5 scans the selected file or folder | F6 scans the system",
                        id="live-current-line",
                    )

            with TabPane("🧊 Freezer", id="tab-freezer"):
                yield DataTable(id="freezer-table", cursor_type="row")
                yield Button("Restore selected", id="btn-thaw")

            # ABA 2: REGRAS E IMPORTAÇÃO DE LINKS (CSV, MD, TXT, JSON)
            with TabPane("Rules and Links", id="tab-rules"):
                with Vertical(id="rules-container"):
                    yield DataTable(id="rules-table", cursor_type="row")
                    with VerticalScroll(id="rule-form"):
                        yield Label(f"[b]Rules and Suspicious Links[/b] ({self.rule_store.data_dir})")
                        with Horizontal(classes="row"):
                            yield Input(placeholder="Code (USR-001)", id="rule-id")
                            yield Input(placeholder="Short name", id="rule-name")
                            yield Select(
                                [
                                    ("Domain", "domain"),
                                    ("URL", "url"),
                                ],
                                value="domain",
                                allow_blank=False,
                                id="rule-type",
                            )
                            yield Select(
                                [
                                    ("High", Severity.HIGH.value),
                                    ("Medium", Severity.MEDIUM.value),
                                    ("Low", Severity.LOW.value),
                                    ("Info", Severity.INFO.value),
                                ],
                                value=Severity.HIGH.value,
                                allow_blank=False,
                                id="rule-severity",
                            )
                        with Horizontal(classes="row"):
                            yield Input(placeholder="Domain, URL, or pattern", id="rule-pattern")
                            yield Input(placeholder="Source", value="Local user", id="rule-source")
                        with Horizontal(classes="row"):
                            yield Input(placeholder="Reason", id="rule-desc")
                            yield Input(placeholder="Notes", id="rule-notes")
                        with Horizontal(classes="row"):
                            yield Button("Save Rule", id="btn-rule-save", variant="success")
                            yield Button("Enable/Disable", id="btn-rule-toggle", variant="warning")
                            yield Button("Remove", id="btn-rule-delete", variant="error")

                        yield Label("[b]Import suspicious link and domain indicators (.CSV, .MD, .TXT, .JSON, .YAML)[/b]")
                        with Horizontal(classes="row"):
                            yield Input(
                                placeholder="File .csv, .md, .txt, .json, or .yaml...",
                                id="rule-io-path",
                            )
                            yield Button("Choose List", id="btn-pick-rule-file")
                            yield Button("Load Links", id="btn-rule-import", variant="primary")
                        with Horizontal(classes="row"):
                            yield Button("Export JSON", id="btn-rule-export-json")
                            yield Button("Export CSV", id="btn-rule-export-csv")
                            yield Button("Export TXT", id="btn-rule-export-txt")
                            yield Button("Export MD", id="btn-rule-export-md")

            # ABA 3: SOBRE E DOAÇÃO PAYPAL
            with TabPane("About", id="tab-about"):
                with VerticalScroll(id="about-scroll"):
                    yield Markdown(self._build_about_markdown())
                    with Vertical(id="paypal-box"):
                        yield Label(f"[b]{__author_credit__}[/b]")
                        yield Static(
                            f"Official PayPal donation: {__donation_email__} (no financial data is collected by the scanner)."
                        )
                        with Horizontal(classes="row"):
                            yield Button("Donate with PayPal", id="btn-donate-paypal", variant="success")
                            yield Input(value=self._get_paypal_url(), id="paypal-url-preview")

        yield Static(
            f"{__author_credit__}  |  {__domain__}  |  F5: Scan Selection  •  F6: Scan System",
            id="app-footer-bar",
        )

    def on_mount(self) -> None:
        inv = self.query_one("#inventory-table", DataTable)
        inv.add_columns("System File Type", "Found", "Scanned", "Clean", "Alerts", "Inj/Inf")
        self._render_inventory_table(create_empty_group_stats())

        self.query_one("#alerts-table", DataTable).add_columns(
            "File", "Line", "Type", "Severity", "Rule", "Snippet"
        )
        self.query_one("#summary-table", DataTable).add_columns(
            "Original file", "Status", "Injection", "Infection", "Max severity", "Rules"
        )
        self.query_one("#freezer-table", DataTable).add_columns("ID", "Original file", "SHA-256", "Date")
        self._refresh_freezer_table()
        self._refresh_baseline_controls()
        self.query_one("#rules-table", DataTable).add_columns(
            "Enabled", "Code", "Source", "Type", "Severity", "Name", "Date"
        )
        self._refresh_rules_table()

    def _refresh_baseline_controls(self) -> None:
        done, when = self.rule_store.is_full_os_baseline_completed()
        for control in ("#target-input", "#btn-pick-folder", "#btn-pick-file", "#btn-start-scan"):
            self.query_one(control).disabled = self._scanning or not done
        message = (
            f"🔓 Baseline {when}: F5 available."
            if done else "🔒 F5 locked: complete F6 before scanning files or folders."
        )
        self.query_one("#app-footer-bar", Static).update(message)
        if not self._scanning and self.current_report is None:
            self.query_one("#live-current-line", Static).update(message)

    def _refresh_freezer_table(self) -> None:
        table = self.query_one("#freezer-table", DataTable)
        table.clear()
        for item in self.freezer_vault.load_entries(only_frozen=True):
            table.add_row(item.freeze_id, item.original_path, item.sha256, item.frozen_at)

    @on(Button.Pressed, "#btn-thaw")
    def handle_thaw(self) -> None:
        entries = self.freezer_vault.load_entries(only_frozen=True)
        idx = self.query_one("#freezer-table", DataTable).cursor_row
        if not (0 <= idx < len(entries)):
            return
        item = entries[idx]
        self.push_screen(
            ConfirmOverwriteModal(f"Restore {item.freeze_id} to {item.original_path}?"),
            lambda yes: self._thaw_selected(item.freeze_id) if yes else None,
        )

    def _thaw_selected(self, freeze_id: str) -> None:
        ok, msg = self.freezer_vault.thaw_file(freeze_id)
        self._refresh_freezer_table()
        self.notify(msg, severity="information" if ok else "error")

    def _render_inventory_table(self, stats: Dict[str, GroupStats]) -> None:
        inv = self.query_one("#inventory-table", DataTable)
        short_labels = {
            "skills_ai": "Skills (SKILL/AGENTS...)",
            ".md": "Markdown (.md)",
            ".txt": "Text (.txt)",
            ".yaml/.yml": "YAML (.yaml / .yml)",
            ".json": "JSON (.json)",
            ".py": "Python (.py)",
            ".js/.ts": "JS / TS (.js / .ts)",
            "outros": "Other scripts/configs",
        }
        tot_found = tot_scan = tot_clean = tot_alert = tot_inj = tot_inf = 0
        rows: List[tuple[str, ...]] = []
        for key, _ in FILE_GROUP_ORDER:
            st = stats[key]
            tot_found += st.found
            tot_scan += st.scanned
            tot_clean += st.clean
            tot_alert += st.alerted
            tot_inj += st.injections
            tot_inf += st.infections
            rows.append((
                short_labels.get(key, key),
                str(st.found),
                str(st.scanned),
                str(st.clean),
                str(st.alerted),
                f"{st.injections}/{st.infections}",
            ))
        rows.append((
            "TOTAL IN SCOPE",
            str(tot_found),
            str(tot_scan),
            str(tot_clean),
            str(tot_alert),
            f"{tot_inj}/{tot_inf}",
        ))
        if inv.row_count == 0:
            for row in rows:
                inv.add_row(*row)
            return
        for row_index, row in enumerate(rows):
            for column_index, value in enumerate(row):
                coordinate = Coordinate(row_index, column_index)
                previous = inv.get_cell_at(coordinate)
                if previous != value:
                    inv.update_cell_at(coordinate, value, update_width=len(value) > len(str(previous)))

    def _get_paypal_url(self) -> str:
        settings = self.rule_store.load_settings()
        return build_paypal_donation_url(override_url=settings.get("paypal_official_donation_url", ""))

    def _build_about_markdown(self) -> str:
        return f"""# {__app_name__} v{__version__} ({__domain__})

*{__app_tagline__}* — **{__author_credit__}**

- **License:** {__license__} | **Site:** {__website__} | **Local data:** `{self.rule_store.data_dir}`
- **Memory efficient scan:**
  1. Map eligible files across the operating system (`.md`, `.txt`, `.yaml`, `.yml`, `.json`, `.py`, `.js`, `.ts`, `SKILL.md`, `AGENTS.md`, `.cursorrules`...).
  2. Update inventory and findings while scanning files line by line.
  3. Press **Esc** to stop a scan at any time.
- **Safety:** Fully offline scanning. Scanned content is never run or sent over the internet.
"""

    @on(Button.Pressed, "#btn-pick-folder")
    def on_pick_folder(self) -> None:
        self.push_screen(
            PathPickerModal(select_directory=True),
            lambda chosen: setattr(self.query_one("#target-input", Input), "value", str(chosen))
            if chosen
            else None,
        )

    @on(Button.Pressed, "#btn-pick-file")
    def on_pick_file(self) -> None:
        def _after_pick(chosen: Optional[Path]) -> None:
            if chosen:
                inp = self.query_one("#target-input", Input)
                cur = inp.value.strip()
                inp.value = f"{cur}; {chosen}" if (cur and Path(cur).is_file()) else str(chosen)

        self.push_screen(PathPickerModal(select_directory=False), _after_pick)

    @on(Button.Pressed, "#btn-start-scan")
    def handle_start_scan_btn(self) -> None:
        self.action_start_scan()

    @on(Button.Pressed, "#btn-full-system-scan")
    def handle_full_system_btn(self) -> None:
        self.action_start_full_system_scan()

    @on(Button.Pressed, "#btn-cancel-scan")
    def handle_cancel_scan_btn(self) -> None:
        self.action_cancel_scan()

    def action_start_full_system_scan(self) -> None:
        if self._scanning:
            return
        roots = get_system_scan_roots()
        roots_str = ", ".join(str(r) for r in roots)
        msg = (
            f"Scan the ENTIRE SYSTEM ({roots_str}) in the background?\n\n"
            "• Stage 1 maps eligible files and Stage 2 scans them line by line. This may take a while.\n"
            "• Findings appear in the table above as the scan runs."
        )
        self.push_screen(
            ConfirmOverwriteModal(msg),
            lambda ok: self._launch_scan(roots, full_system=True) if ok else None,
        )

    def action_start_scan(self) -> None:
        if self._scanning:
            return
        if not self.rule_store.is_full_os_baseline_completed()[0]:
            self.notify("🔒 Complete a full system scan (F6) first.", severity="warning")
            return
        raw_val = self.query_one("#target-input", Input).value.strip()
        if not raw_val:
            # Se o campo estiver vazio, inicia direto no SO do usuário
            self.action_start_full_system_scan()
            return

        targets = [p for p in parse_target_input(raw_val) if p.exists()]
        if not targets:
            self.notify("Path not found. Choose a valid folder or use F6 for the full system.", severity="error")
            return
        self._launch_scan(targets, full_system=False)

    def _launch_scan(self, targets: List[Path], full_system: bool) -> None:
        if not full_system and not self.rule_store.is_full_os_baseline_completed()[0]:
            self.notify("🔒 Individual scans are locked until F6 completes.", severity="warning")
            return
        try:
            max_mb = float(self.query_one("#inp-max-mb", Input).value.strip() or "0")
            max_depth = int(self.query_one("#inp-max-depth", Input).value.strip() or "25")
        except ValueError:
            self.notify("Invalid numeric values for MB limit or maximum depth.", severity="error")
            return

        max_bytes = int(max_mb * 1024 * 1024) if max_mb > 0 else 0
        config = ScanConfig(
            include_subfolders=True if full_system else self.query_one("#chk-subfolders", Checkbox).value,
            ignore_default_dirs=self.query_one("#chk-ignore-dirs", Checkbox).value,
            max_file_size_bytes=max_bytes,
            max_depth=max(40, max_depth) if full_system else max(0, max_depth),
            full_system_mode=full_system,
            auto_freeze_suspicious=self.query_one("#chk-auto-freeze", Checkbox).value,
            scan_prompt_injection=self.query_one("#chk-prompt-injection", Checkbox).value,
            enable_python_plugins=False,
        )

        self._cancel_event.clear()
        self._scanning = True
        self._last_scan_full_system = full_system
        self._all_live_findings.clear()
        self._displayed_findings.clear()
        self.query_one("#alerts-table", DataTable).clear()
        self.query_one("#summary-table", DataTable).clear()
        self._render_inventory_table(create_empty_group_stats())
        self.query_one("#finding-detail-bar", Static).update(
            "Scan in progress... Findings will appear in the table above."
        )

        self.query_one("#btn-start-scan", Button).disabled = True
        self.query_one("#btn-full-system-scan", Button).disabled = True
        self.query_one("#btn-cancel-scan", Button).disabled = False
        self.query_one("#btn-export-json", Button).disabled = True
        self.query_one("#btn-export-csv", Button).disabled = True

        audit_log = self.query_one("#live-audit-log", RichLog)
        audit_log.clear()
        scope_label = "Entire system (" + ", ".join(str(x) for x in targets) + ")" if full_system else " ".join(str(t_p) for t_p in targets)
        audit_log.write(f"[bold cyan]→ [Stage 1/2] Mapping files: {rich_escape(scope_label)}[/bold cyan]")
        self.query_one("#live-current-line", Static).update("→ [Stage 1/2] Finding eligible files...")

        self._run_scan_worker(targets, config)

    def action_cancel_scan(self) -> None:
        if self._scanning:
            self._cancel_event.set()
            self.query_one("#live-current-line", Static).update("⏹ Stopping scan...")

    @work(thread=True)
    def _run_scan_worker(self, targets: List[Path], config: ScanConfig) -> None:
        scanner = SkillScanner(rule_store=self.rule_store, config=config)
        last_disc_tick = 0.0
        last_prog_tick = 0.0
        local_stats = create_empty_group_stats()
        stage2_announced = False

        def _on_discovery(total_found: int, g_stats: Dict[str, GroupStats], latest_path: str) -> None:
            nonlocal last_disc_tick, local_stats
            local_stats = g_stats
            now = time.monotonic()
            if (now - last_disc_tick) < 0.08 and total_found > 1:
                return
            last_disc_tick = now
            # Cópia leve das 8 linhas da tabela fixa
            snapshot = {k: GroupStats(**vars(v)) for k, v in g_stats.items()}
            self.call_from_thread(
                self._update_stage1_ui,
                total_found,
                snapshot,
                Path(latest_path).name,
            )

        def _on_file_progress(fpath: str, pct: int, inj: int, inf: int) -> None:
            nonlocal last_prog_tick, stage2_announced
            if not stage2_announced:
                stage2_announced = True
                tot_disc = sum(v.found for v in local_stats.values())
                snapshot = {k: GroupStats(**vars(v)) for k, v in local_stats.items()}
                self.call_from_thread(self._announce_stage2_ui, tot_disc, snapshot)

            if pct >= 100:
                return
            now = time.monotonic()
            if (now - last_prog_tick) < 0.04 and pct > 0:
                return
            last_prog_tick = now
            line_str = format_audit_progress_line(Path(fpath).name, pct, inj, inf)
            self.call_from_thread(self._update_file_progress_ui, f"[Stage 2/2] → {line_str}")

        def _on_file_finished(file_res: FileScanResult) -> None:
            if file_res.skipped or file_res.error:
                return
            inj = file_res.injection_count
            inf = file_res.infection_count
            line_str = format_audit_progress_line(Path(file_res.file_path).name, 100, inj, inf)
            color = "bold red" if (inj + inf) > 0 else "bright_green"
            snapshot = {k: GroupStats(**vars(v)) for k, v in local_stats.items()}
            self.call_from_thread(
                self._on_live_file_completed_ui,
                f"[{color}]→ {rich_escape(line_str)}[/{color}]",
                list(file_res.findings),
                snapshot,
            )

        report = scanner.scan_targets(
            targets=targets,
            cancel_event=self._cancel_event,
            live_result_callback=_on_file_finished,
            file_progress_callback=_on_file_progress,
            discovery_callback=_on_discovery,
        )
        self.call_from_thread(self._on_scan_finished, report)

    def _update_stage1_ui(self, total_found: int, snapshot: Dict[str, GroupStats], short_name: str) -> None:
        self._render_inventory_table(snapshot)
        if not self._cancel_event.is_set():
            self.query_one("#live-current-line", Static).update(
                f"[Stage 1/2] Mapping system: {total_found} files found ({short_name})"
            )

    def _update_file_progress_ui(self, line: str) -> None:
        if not self._cancel_event.is_set():
            self.query_one("#live-current-line", Static).update(line)

    def _announce_stage2_ui(self, total_found: int, snapshot: Dict[str, GroupStats]) -> None:
        self._render_inventory_table(snapshot)
        self.query_one("#live-audit-log", RichLog).write(
            f"[bold cyan]→ [Stage 2/2] {total_found} files mapped. Starting line by line scan.[/bold cyan]"
        )

    def _on_live_file_completed_ui(
        self,
        formatted_markup: str,
        new_findings: List[Finding],
        snapshot: Dict[str, GroupStats],
    ) -> None:
        # 1. Atualiza a Tabela Fixa de Inventário no topo
        self._render_inventory_table(snapshot)
        # 2. Se encontrou algo neste arquivo, insere IMEDIATAMENTE na Tabela Fixa de Resultados acima!
        if new_findings:
            self._all_live_findings.extend(new_findings)
            for fn in new_findings:
                if self._finding_passes_filters(fn):
                    self._displayed_findings.append(fn)
                    self._add_finding_row(fn)
            if len(self._displayed_findings) == len(new_findings):
                self._show_finding_detail(self._displayed_findings[0])
        # 3. Escreve a linha 100% do arquivo no console correndo abaixo
        self.query_one("#live-audit-log", RichLog).write(formatted_markup)

    def _finding_passes_filters(self, fn: Finding) -> bool:
        sev_filter = str(self.query_one("#sel-filter-severity", Select).value)
        cat_filter = str(self.query_one("#sel-filter-category", Select).value)
        name_filter = self.query_one("#filter-name-input", Input).value.strip().lower()
        if sev_filter != "all" and fn.severity.value != sev_filter:
            return False
        if cat_filter != "all" and fn.category.value != cat_filter:
            return False
        if name_filter and name_filter not in fn.file_path.lower():
            return False
        return True

    def _add_finding_row(self, finding: Finding) -> None:
        kind = "INJECTION" if finding.category == Category.PROMPT_INJECTION else "INFECTION"
        self.query_one("#alerts-table", DataTable).add_row(
            Path(finding.file_path).name,
            str(finding.line_number or "-"),
            kind,
            t(f"severity.{finding.severity.value}"),
            finding.rule_id,
            finding.snippet[:68],
        )

    def _on_scan_finished(self, report: ScanReport) -> None:
        self._scanning = False
        self.current_report = report
        if self._last_scan_full_system and not report.cancelled and report.total_examined_count > 0:
            self.rule_store.mark_full_os_baseline_completed()
        self._refresh_baseline_controls()
        self.query_one("#btn-full-system-scan", Button).disabled = False
        self.query_one("#btn-cancel-scan", Button).disabled = True
        self.query_one("#btn-export-json", Button).disabled = False
        self.query_one("#btn-export-csv", Button).disabled = False
        for fmt in ("csv", "json", "md", "txt"):
            self.query_one(f"#btn-table-{fmt}", Button).disabled = not bool(report.files_with_alerts)
        summary = self.query_one("#summary-table", DataTable)
        summary.clear()
        for item in report.files_with_alerts:
            summary.add_row(item.file_path, "FROZEN" if item.is_frozen else "ALERT",
                            str(item.injection_count), str(item.infection_count),
                            item.highest_severity.value if item.highest_severity else "-",
                            ", ".join(sorted({f.rule_id for f in item.findings})))
        self._refresh_freezer_table()

        self._render_inventory_table(report.group_stats)
        total_inj = sum(v.injections for v in report.group_stats.values())
        total_inf = sum(v.infections for v in report.group_stats.values())
        end_status = "STOPPED BY USER" if report.cancelled else "COMPLETE"

        self.query_one("#live-current-line", Static).update(
            f"✓ Scan {end_status}: {report.total_examined_count} scanned | "
            f"{report.total_clean_count} clean | {len(report.files_with_alerts)} with alerts "
            f"({total_inj} injection {total_inf} infection)"
        )
        if not self._all_live_findings:
            self.query_one("#finding-detail-bar", Static).update(
                "✓ No injection or infection indicators found in scanned files."
            )

    @on(Select.Changed, "#sel-filter-severity")
    @on(Select.Changed, "#sel-filter-category")
    @on(Input.Changed, "#filter-name-input")
    def _on_filters_changed(self) -> None:
        alerts_table = self.query_one("#alerts-table", DataTable)
        alerts_table.clear()
        self._displayed_findings.clear()
        for fn in self._all_live_findings:
            if self._finding_passes_filters(fn):
                self._displayed_findings.append(fn)
                self._add_finding_row(fn)
        if self._displayed_findings:
            self._show_finding_detail(self._displayed_findings[0])

    @on(DataTable.RowHighlighted, "#alerts-table")
    @on(DataTable.RowSelected, "#alerts-table")
    def _on_alert_row_selected(self, event: DataTable.RowHighlighted | DataTable.RowSelected) -> None:
        idx = event.cursor_row
        if 0 <= idx < len(self._displayed_findings):
            self._show_finding_detail(self._displayed_findings[idx])

    def _show_finding_detail(self, finding: Finding) -> None:
        kind = "INJECTION" if finding.category == Category.PROMPT_INJECTION else "INFECTION"
        bar = self.query_one("#finding-detail-bar", Static)
        bar.update(
            f"[bold yellow]\\[{rich_escape(finding.rule_id)} | {kind} | L{finding.line_number or '-'}][/bold yellow] "
            f"[b]{rich_escape(finding.file_path)}[/b]\n"
            f"[yellow]Snippet:[/yellow] {rich_escape(finding.snippet[:120])}  •  "
            f"[cyan]Review:[/cyan] {rich_escape(finding.guidance[:130])}"
        )

    @on(Button.Pressed, "#btn-export-json")
    def handle_export_json(self) -> None:
        if not self.current_report:
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        ok, msg = export_report_json(self.current_report, Path.cwd() / f"suiteplay_report_{stamp}.json")
        self.notify(msg, severity="information" if ok else "error")

    @on(Button.Pressed, "#btn-export-csv")
    def handle_export_csv(self) -> None:
        if not self.current_report:
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        ok, msg = export_report_csv(self.current_report, Path.cwd() / f"suiteplay_report_{stamp}.csv")
        self.notify(msg, severity="information" if ok else "error")

    @on(Button.Pressed, "#btn-table-csv")
    @on(Button.Pressed, "#btn-table-json")
    @on(Button.Pressed, "#btn-table-md")
    @on(Button.Pressed, "#btn-table-txt")
    def handle_table_export(self, event: Button.Pressed) -> None:
        if not self.current_report:
            return
        fmt = event.button.id.removeprefix("btn-table-")
        destination = Path.cwd() / f"suiteplay_table_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{fmt}"
        ok, msg = export_infected_summary_table(self.current_report, destination, overwrite=False)
        self.notify(msg, severity="information" if ok else "error")

    def _refresh_rules_table(self) -> None:
        table = self.query_one("#rules-table", DataTable)
        table.clear()
        self._all_loaded_rules = self.rule_store.get_all_rules(only_enabled=False)
        for r in self._all_loaded_rules:
            table.add_row(
                "Yes" if r.enabled else "No",
                r.id,
                "Built in" if r.is_builtin else r.source,
                r.entry_type,
                t(f"severity.{r.severity.value}"),
                r.name,
                r.added_at[:10],
            )

    @on(DataTable.RowSelected, "#rules-table")
    def _on_rule_row_selected(self, event: DataTable.RowSelected) -> None:
        idx = event.cursor_row
        if 0 <= idx < len(self._all_loaded_rules):
            rule = self._all_loaded_rules[idx]
            if not rule.is_builtin:
                self.query_one("#rule-id", Input).value = rule.id
                self.query_one("#rule-name", Input).value = rule.name
                self.query_one("#rule-pattern", Input).value = rule.pattern
                self.query_one("#rule-source", Input).value = rule.source
                self.query_one("#rule-desc", Input).value = rule.description
                self.query_one("#rule-notes", Input).value = rule.notes

    @on(Button.Pressed, "#btn-rule-save")
    def handle_rule_save(self) -> None:
        rule_id = self.query_one("#rule-id", Input).value.strip()
        pattern = self.query_one("#rule-pattern", Input).value.strip()
        if not rule_id or not pattern:
            self.notify("Enter a code and pattern or domain.", severity="error")
            return

        entry_type = str(self.query_one("#rule-type", Select).value)
        sev_val = str(self.query_one("#rule-severity", Select).value)
        name = self.query_one("#rule-name", Input).value.strip() or rule_id
        source = self.query_one("#rule-source", Input).value.strip() or "Local user"
        desc = self.query_one("#rule-desc", Input).value.strip() or "Local custom rule."
        notes = self.query_one("#rule-notes", Input).value.strip()

        cat = Category.SUSPICIOUS_LINKS if entry_type in {"domain", "url"} else Category.CUSTOM
        new_rule = RuleDefinition(
            id=rule_id,
            name=name,
            description=desc,
            severity=Severity(sev_val),
            category=cat,
            guidance=notes or "Review the detected address or pattern.",
            pattern=pattern,
            entry_type=entry_type,
            notes=notes,
            source=source,
            is_builtin=False,
        )

        ok, msg = self.rule_store.add_or_update_custom_rule(new_rule, overwrite=False)
        if ok:
            self._refresh_rules_table()
            self.notify(msg, severity="information")
            return

        if "already exists" in msg:
            self.push_screen(
                ConfirmOverwriteModal(f"Overwrite rule '{rule_id}'?"),
                lambda c: (
                    self.rule_store.add_or_update_custom_rule(new_rule, overwrite=True),
                    self._refresh_rules_table(),
                )
                if c
                else None,
            )
        else:
            self.notify(msg, severity="error")

    @on(Button.Pressed, "#btn-rule-toggle")
    def handle_rule_toggle(self) -> None:
        idx = self.query_one("#rules-table", DataTable).cursor_row
        if 0 <= idx < len(self._all_loaded_rules):
            ok, msg = self.rule_store.toggle_rule(self._all_loaded_rules[idx].id)
            self._refresh_rules_table()
            self.notify(msg, severity="information" if ok else "error")

    @on(Button.Pressed, "#btn-rule-delete")
    def handle_rule_delete(self) -> None:
        idx = self.query_one("#rules-table", DataTable).cursor_row
        if 0 <= idx < len(self._all_loaded_rules):
            rule = self._all_loaded_rules[idx]
            if rule.is_builtin:
                self.notify("Built in rules are protected and cannot be removed.", severity="warning")
                return
            self.push_screen(
                ConfirmOverwriteModal(f"Remove rule '{rule.id}'?"),
                lambda c: (
                    self.rule_store.remove_custom_rule(rule.id),
                    self._refresh_rules_table(),
                )
                if c
                else None,
            )

    @on(Button.Pressed, "#btn-pick-rule-file")
    def handle_pick_rule_file(self) -> None:
        self.push_screen(
            PathPickerModal(select_directory=False),
            lambda chosen: setattr(self.query_one("#rule-io-path", Input), "value", str(chosen))
            if chosen
            else None,
        )

    @on(Button.Pressed, "#btn-rule-import")
    def handle_rule_import(self) -> None:
        raw_path = self.query_one("#rule-io-path", Input).value.strip().strip('"')
        if not raw_path:
            self.notify("Choose a .csv, .md, .txt, .json, or .yaml file.", severity="error")
            return
        custom_source = self.query_one("#rule-source", Input).value.strip()
        src_label = custom_source if (custom_source and custom_source not in {"Usuário local", "Local user"}) else None
        added, skipped, _ = self.rule_store.import_rules_from_file(
            Path(raw_path).expanduser(),
            overwrite_existing=False,
            default_source_label=src_label,
        )
        self._refresh_rules_table()
        self.notify(f"{added} links or rules loaded; {skipped} skipped.", severity="information")

    @on(Button.Pressed, "#btn-rule-export-json")
    def handle_rule_export_json(self) -> None:
        self._export_rules_helper("json")

    @on(Button.Pressed, "#btn-rule-export-csv")
    def handle_rule_export_csv(self) -> None:
        self._export_rules_helper("csv")

    @on(Button.Pressed, "#btn-rule-export-txt")
    def handle_rule_export_txt(self) -> None:
        self._export_rules_helper("txt")

    @on(Button.Pressed, "#btn-rule-export-md")
    def handle_rule_export_md(self) -> None:
        self._export_rules_helper("md")

    def _export_rules_helper(self, fmt: str) -> None:
        raw_path = self.query_one("#rule-io-path", Input).value.strip().strip('"')
        dest = (
            Path(raw_path).expanduser()
            if raw_path
            else Path.cwd() / f"suiteplay_custom_rules.{fmt}"
        )
        if dest.exists():
            self.push_screen(
                ConfirmOverwriteModal(f"Overwrite '{dest}'?"),
                lambda c: self.notify(self.rule_store.export_custom_rules(dest, fmt=fmt, overwrite=True)[1])
                if c
                else None,
            )
        else:
            _, msg = self.rule_store.export_custom_rules(dest, fmt=fmt, overwrite=False)
            self.notify(msg)

    @on(Button.Pressed, "#btn-donate-paypal")
    def handle_donate_paypal(self) -> None:
        url = self._get_paypal_url()
        try:
            webbrowser.open(url)
        except Exception:
            self.notify(f"Link PayPal: {url}")
