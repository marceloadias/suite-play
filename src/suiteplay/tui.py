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
        title = "Escolher Pasta" if self.select_directory else "Escolher Arquivo"
        with Vertical(id="picker-dialog"):
            yield Label(f"[b]{title}[/b]")
            yield Input(value=str(self.start_dir), id="picker-root-input")
            yield DirectoryTree(str(self.start_dir), id="picker-tree")
            yield Label(f"Selecionado: {self.selected_path or '(selecione um item)'}", id="picker-selected")
            with Horizontal(id="picker-buttons"):
                yield Button("Subir (..)", id="btn-picker-up")
                yield Button("Cancelar", id="btn-picker-cancel", variant="warning")
                yield Button("Confirmar", id="btn-picker-confirm", variant="success")

    @on(DirectoryTree.DirectorySelected, "#picker-tree")
    def handle_dir_selected(self, event: DirectoryTree.DirectorySelected) -> None:
        if self.select_directory:
            self.selected_path = Path(event.path)
            self.query_one("#picker-selected", Label).update(f"Pasta: {self.selected_path}")

    @on(DirectoryTree.FileSelected, "#picker-tree")
    def handle_file_selected(self, event: DirectoryTree.FileSelected) -> None:
        fpath = Path(event.path)
        self.selected_path = fpath.parent if self.select_directory else fpath
        self.query_one("#picker-selected", Label).update(f"Selecionado: {self.selected_path}")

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
            yield Label("[b]Confirmação[/b]")
            yield Static(self.message)
            with Horizontal(id="confirm-actions"):
                yield Button("Cancelar", id="btn-confirm-no")
                yield Button("Confirmar", id="btn-confirm-yes", variant="warning")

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
        Binding("escape", "cancel_scan", "Parar Scanner (ESC)", priority=True),
        Binding("f5", "start_scan", "Varrer Seleção (F5)"),
        Binding("f6", "start_full_system_scan", "Varrer SO Inteiro (F6)"),
        Binding("ctrl+q", "quit", "Sair"),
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
        height: 60%;
        background: #050608;
    }
    #summary-table { height: 40%; background: #10151d; }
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
                            placeholder="Deixe vazio para varrer o SO inteiro ou informe pasta/arquivos...",
                            id="target-input",
                        )
                        yield Button("Pasta", id="btn-pick-folder", variant="primary")
                        yield Button("Arquivo", id="btn-pick-file")
                    with Horizontal(classes="row"):
                        yield Button("F5 Seleção", id="btn-start-scan", variant="success")
                        yield Button("F6 Varrer SO", id="btn-full-system-scan", variant="warning")
                        yield Button("ESC Parar", id="btn-cancel-scan", variant="error", disabled=True)
                        yield Checkbox("Geladeira auto", value=True, id="chk-auto-freeze")
                    with Collapsible(title="Opções e exportação", collapsed=True, id="scan-options"):
                        with Horizontal(classes="row"):
                            yield Checkbox("Subpastas", value=True, id="chk-subfolders")
                            yield Checkbox("Ignorar .git/node_modules/.venv", value=True, id="chk-ignore-dirs")
                            yield Label("MB(0=tudo):")
                            yield Input(value="0", id="inp-max-mb", classes="small-input")
                            yield Label("Profund.:")
                            yield Input(value="25", id="inp-max-depth", classes="small-input")
                        with Horizontal(classes="row"):
                            yield Button("JSON", id="btn-export-json", disabled=True)
                            yield Button("CSV", id="btn-export-csv", disabled=True)
                            yield Button("Tabela CSV", id="btn-table-csv", disabled=True)
                            yield Button("Tabela JSON", id="btn-table-json", disabled=True)
                            yield Button("Tabela MD", id="btn-table-md", disabled=True)
                            yield Button("Tabela TXT", id="btn-table-txt", disabled=True)

                # TOPO FIXO: Inventário por tipo + Resultados aparecendo em tempo real
                with Horizontal(id="top-fixed-split"):
                    with Vertical(id="inventory-panel"):
                        yield DataTable(id="inventory-table", cursor_type="row")
                    with Vertical(id="findings-panel"):
                        with Horizontal(id="filter-bar"):
                            yield Select(
                                [
                                    ("Severidade: Todas", "all"),
                                    ("Alta", Severity.HIGH.value),
                                    ("Média", Severity.MEDIUM.value),
                                    ("Baixa", Severity.LOW.value),
                                    ("Informativa", Severity.INFO.value),
                                ],
                                value="all",
                                allow_blank=False,
                                id="sel-filter-severity",
                            )
                            yield Select(
                                [
                                    ("Categoria: Todas", "all"),
                                    ("Links Suspeitos", Category.SUSPICIOUS_LINKS.value),
                                    ("Prompt Injection", Category.PROMPT_INJECTION.value),
                                    ("Credenciais/.env", Category.CREDENTIAL_ACCESS.value),
                                    ("Execução/Download", Category.COMMAND_EXECUTION.value),
                                    ("Ofuscação", Category.OBFUSCATION.value),
                                    ("Caminhos Sensíveis", Category.SENSITIVE_REFS.value),
                                    ("Personalizadas", Category.CUSTOM.value),
                                ],
                                value="all",
                                allow_blank=False,
                                id="sel-filter-category",
                            )
                            yield Input(placeholder="Filtrar resultado por arquivo...", id="filter-name-input")
                        yield DataTable(id="alerts-table", cursor_type="row")
                        yield DataTable(id="summary-table", cursor_type="row")
                        yield Static(
                            "Detecções heurísticas são indícios para revisão humana (selecione um alerta acima para ver o trecho).",
                            id="finding-detail-bar",
                        )

                # ABAIXO: Scanner correndo linha por linha (memória limitada a 250 linhas visíveis)
                with Vertical(id="bottom-scanner-box"):
                    yield Static(
                        "$ pronto — F5 varre a pasta/arquivo selecionado | F6 varre o SO inteiro em background | ESC para a qualquer momento",
                        id="live-current-line",
                    )
                    yield RichLog(
                        id="live-audit-log",
                        max_lines=250,
                        wrap=False,
                        highlight=False,
                        markup=True,
                    )

            with TabPane("🧊 Geladeira", id="tab-freezer"):
                yield DataTable(id="freezer-table", cursor_type="row")
                yield Button("Descongelar selecionado", id="btn-thaw")

            # ABA 2: REGRAS E IMPORTAÇÃO DE LINKS (CSV, MD, TXT, JSON)
            with TabPane("Regras e Links", id="tab-rules"):
                with Vertical(id="rules-container"):
                    yield DataTable(id="rules-table", cursor_type="row")
                    with VerticalScroll(id="rule-form"):
                        yield Label(f"[b]Regras e Links Suspeitos[/b] ({self.rule_store.data_dir})")
                        with Horizontal(classes="row"):
                            yield Input(placeholder="Código (USR-001)", id="rule-id")
                            yield Input(placeholder="Nome curto", id="rule-name")
                            yield Select(
                                [
                                    ("Domínio", "domain"),
                                    ("URL", "url"),
                                    ("Regex", "regex"),
                                    ("Literal", "literal"),
                                ],
                                value="domain",
                                allow_blank=False,
                                id="rule-type",
                            )
                            yield Select(
                                [
                                    ("Alta", Severity.HIGH.value),
                                    ("Média", Severity.MEDIUM.value),
                                    ("Baixa", Severity.LOW.value),
                                    ("Informativa", Severity.INFO.value),
                                ],
                                value=Severity.HIGH.value,
                                allow_blank=False,
                                id="rule-severity",
                            )
                        with Horizontal(classes="row"):
                            yield Input(placeholder="Domínio, URL ou padrão", id="rule-pattern")
                            yield Input(placeholder="Origem", value="Usuário local", id="rule-source")
                        with Horizontal(classes="row"):
                            yield Input(placeholder="Motivo", id="rule-desc")
                            yield Input(placeholder="Observação", id="rule-notes")
                        with Horizontal(classes="row"):
                            yield Button("Salvar Regra", id="btn-rule-save", variant="success")
                            yield Button("Ativar/Desativar", id="btn-rule-toggle", variant="warning")
                            yield Button("Remover", id="btn-rule-delete", variant="error")

                        yield Label("[b]Carregar mais links encontrados como vírus (.CSV, .MD, .TXT, .JSON, .YAML)[/b]")
                        with Horizontal(classes="row"):
                            yield Input(
                                placeholder="Arquivo .csv, .md, .txt, .json ou .yaml...",
                                id="rule-io-path",
                            )
                            yield Button("Escolher Lista", id="btn-pick-rule-file")
                            yield Button("Carregar Links", id="btn-rule-import", variant="primary")
                        with Horizontal(classes="row"):
                            yield Button("Exportar JSON", id="btn-rule-export-json")
                            yield Button("Exportar CSV", id="btn-rule-export-csv")
                            yield Button("Exportar TXT", id="btn-rule-export-txt")
                            yield Button("Exportar MD", id="btn-rule-export-md")

            # ABA 3: SOBRE E DOAÇÃO PAYPAL
            with TabPane("Sobre", id="tab-about"):
                with VerticalScroll(id="about-scroll"):
                    yield Markdown(self._build_about_markdown())
                    with Vertical(id="paypal-box"):
                        yield Label(f"[b]{__author_credit__}[/b]")
                        yield Static(
                            f"Doação oficial via PayPal: {__donation_email__} (nenhum dado financeiro é coletado no app)."
                        )
                        with Horizontal(classes="row"):
                            yield Button("Doar com PayPal", id="btn-donate-paypal", variant="success")
                            yield Input(value=self._get_paypal_url(), id="paypal-url-preview")

        yield Static(
            f"{__author_credit__}  |  {__domain__}  |  ESC: Parar Imediatamente  •  F5: Varrer Pasta  •  F6: SO Inteiro (BG)",
            id="app-footer-bar",
        )

    def on_mount(self) -> None:
        inv = self.query_one("#inventory-table", DataTable)
        inv.add_columns("Tipo no SO", "Encontr.", "Analis.", "Limpos", "Alertas", "Inj/Inf")
        self._render_inventory_table(create_empty_group_stats())

        self.query_one("#alerts-table", DataTable).add_columns(
            "Arquivo", "Linha", "Tipo", "Severidade", "Regra", "Trecho"
        )
        self.query_one("#summary-table", DataTable).add_columns(
            "Arquivo original", "Status", "Injection", "Infection", "Severidade máx.", "Regras"
        )
        self.query_one("#freezer-table", DataTable).add_columns("ID", "Arquivo original", "SHA-256", "Data")
        self._refresh_freezer_table()
        self._refresh_baseline_controls()
        self.query_one("#rules-table", DataTable).add_columns(
            "Ativa", "Código", "Origem", "Tipo", "Severidade", "Nome", "Data"
        )
        self._refresh_rules_table()

    def _refresh_baseline_controls(self) -> None:
        done, when = self.rule_store.is_full_os_baseline_completed()
        for control in ("#target-input", "#btn-pick-folder", "#btn-pick-file", "#btn-start-scan"):
            self.query_one(control).disabled = self._scanning or not done
        message = (
            f"🔓 Baseline {when}: F5 liberado."
            if done else "🔒 F5 bloqueado: conclua F6 para liberar arquivos/pastas."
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
            ConfirmOverwriteModal(f"Restaurar {item.freeze_id} para {item.original_path}?"),
            lambda yes: self._thaw_selected(item.freeze_id) if yes else None,
        )

    def _thaw_selected(self, freeze_id: str) -> None:
        ok, msg = self.freezer_vault.thaw_file(freeze_id)
        self._refresh_freezer_table()
        self.notify(msg, severity="information" if ok else "error")

    def _render_inventory_table(self, stats: Dict[str, GroupStats]) -> None:
        inv = self.query_one("#inventory-table", DataTable)
        inv.clear()
        short_labels = {
            "skills_ai": "Skills & IA (SKILL/AGENTS...)",
            ".md": "Markdown (.md)",
            ".txt": "Texto (.txt)",
            ".yaml/.yml": "YAML (.yaml / .yml)",
            ".json": "JSON (.json)",
            ".py": "Python (.py)",
            ".js/.ts": "JS / TS (.js / .ts)",
            "outros": "Outros scripts/configs",
        }
        tot_found = tot_scan = tot_clean = tot_alert = tot_inj = tot_inf = 0
        for key, _ in FILE_GROUP_ORDER:
            st = stats[key]
            tot_found += st.found
            tot_scan += st.scanned
            tot_clean += st.clean
            tot_alert += st.alerted
            tot_inj += st.injections
            tot_inf += st.infections
            inv.add_row(
                short_labels.get(key, key),
                str(st.found),
                str(st.scanned),
                str(st.clean),
                str(st.alerted),
                f"{st.injections}/{st.infections}",
            )
        inv.add_row(
            "TOTAL NO ESCOPO",
            str(tot_found),
            str(tot_scan),
            str(tot_clean),
            str(tot_alert),
            f"{tot_inj}/{tot_inf}",
        )

    def _get_paypal_url(self) -> str:
        settings = self.rule_store.load_settings()
        return build_paypal_donation_url(override_url=settings.get("paypal_official_donation_url", ""))

    def _build_about_markdown(self) -> str:
        return f"""# {__app_name__} v{__version__} ({__domain__})

*{__app_tagline__}* — **{__author_credit__}**

- **Licença:** {__license__} | **Site:** {__website__} | **Dados locais:** `{self.rule_store.data_dir}`
- **Fluxo em Etapas com Economia de Memória:**
  1. Mapeia no sistema operacional todos os arquivos elegíveis (`.md`, `.txt`, `.yaml`, `.yml`, `.json`, `.py`, `.js`, `.ts`, `SKILL.md`, `AGENTS.md`, `.cursorrules`...).
  2. Mantém a tabela fixa no topo atualizando contagens e resultados ao vivo enquanto o scanner corre abaixo linha por linha.
  3. Pode ser interrompido a qualquer momento pressionando **ESC**.
- **Segurança:** 100% offline, sem IA, sem enviar arquivos para a internet e sem executar conteúdo analisado.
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
            f"Varrer o SISTEMA INTEIRO ({roots_str}) em background?\n\n"
            "• Etapa 1 mapeia os arquivos no SO e Etapa 2 varre linha por linha (demora mais tempo).\n"
            "• Resultados sobem na tabela fixa acima em tempo real. Pressione ESC a qualquer momento para parar."
        )
        self.push_screen(
            ConfirmOverwriteModal(msg),
            lambda ok: self._launch_scan(roots, full_system=True) if ok else None,
        )

    def action_start_scan(self) -> None:
        if self._scanning:
            return
        if not self.rule_store.is_full_os_baseline_completed()[0]:
            self.notify("🔒 Execute primeiro a varredura completa do SO (F6).", severity="warning")
            return
        raw_val = self.query_one("#target-input", Input).value.strip()
        if not raw_val:
            # Se o campo estiver vazio, inicia direto no SO do usuário
            self.action_start_full_system_scan()
            return

        targets = [p for p in parse_target_input(raw_val) if p.exists()]
        if not targets:
            self.notify("Caminho não encontrado. Escolha uma pasta válida ou use F6 para o SO Inteiro.", severity="error")
            return
        self._launch_scan(targets, full_system=False)

    def _launch_scan(self, targets: List[Path], full_system: bool) -> None:
        if not full_system and not self.rule_store.is_full_os_baseline_completed()[0]:
            self.notify("🔒 Varredura individual bloqueada até concluir F6.", severity="warning")
            return
        try:
            max_mb = float(self.query_one("#inp-max-mb", Input).value.strip() or "0")
            max_depth = int(self.query_one("#inp-max-depth", Input).value.strip() or "25")
        except ValueError:
            self.notify("Valores numéricos inválidos para limite MB ou profundidade.", severity="error")
            return

        max_bytes = int(max_mb * 1024 * 1024) if max_mb > 0 else 0
        config = ScanConfig(
            include_subfolders=True if full_system else self.query_one("#chk-subfolders", Checkbox).value,
            ignore_default_dirs=self.query_one("#chk-ignore-dirs", Checkbox).value,
            max_file_size_bytes=max_bytes,
            max_depth=max(40, max_depth) if full_system else max(0, max_depth),
            full_system_mode=full_system,
            auto_freeze_suspicious=self.query_one("#chk-auto-freeze", Checkbox).value,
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
            "Varredura em andamento... Resultados encontrados aparecerão automaticamente na tabela acima (ESC para parar)."
        )

        self.query_one("#btn-start-scan", Button).disabled = True
        self.query_one("#btn-full-system-scan", Button).disabled = True
        self.query_one("#btn-cancel-scan", Button).disabled = False
        self.query_one("#btn-export-json", Button).disabled = True
        self.query_one("#btn-export-csv", Button).disabled = True

        audit_log = self.query_one("#live-audit-log", RichLog)
        audit_log.clear()
        scope_label = "SO Inteiro (" + ", ".join(str(x) for x in targets) + ")" if full_system else " ".join(str(t_p) for t_p in targets)
        audit_log.write(f"[bold cyan]→ [Etapa 1/2] Mapeando arquivos no SO: {rich_escape(scope_label)} (ESC para parar)[/bold cyan]")
        self.query_one("#live-current-line", Static).update("→ [Etapa 1/2] Buscando arquivos elegíveis no SO...")

        self._run_scan_worker(targets, config)

    def action_cancel_scan(self) -> None:
        if self._scanning:
            self._cancel_event.set()
            self.query_one("#live-current-line", Static).update("⏹ Parando imediatamente (ESC pressionado)...")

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
            self.call_from_thread(
                self.query_one("#live-current-line", Static).update,
                f"[Etapa 2/2 | ESC p/ parar] → {line_str}",
            )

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
        self.query_one("#live-current-line", Static).update(
            f"[Etapa 1/2 | ESC p/ parar] Mapeando SO: {total_found} arquivos encontrados ({short_name})"
        )

    def _announce_stage2_ui(self, total_found: int, snapshot: Dict[str, GroupStats]) -> None:
        self._render_inventory_table(snapshot)
        self.query_one("#live-audit-log", RichLog).write(
            f"[bold cyan]→ [Etapa 2/2] {total_found} arquivos mapeados. Iniciando varredura linha por linha (ESC para parar):[/bold cyan]"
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
            summary.add_row(item.file_path, "CONGELADO" if item.is_frozen else "ALERTA",
                            str(item.injection_count), str(item.infection_count),
                            item.highest_severity.value if item.highest_severity else "-",
                            ", ".join(sorted({f.rule_id for f in item.findings})))
        self._refresh_freezer_table()

        self._render_inventory_table(report.group_stats)
        total_inj = sum(v.injections for v in report.group_stats.values())
        total_inf = sum(v.infections for v in report.group_stats.values())
        end_status = "INTERROMPIDA PELO USUÁRIO (ESC)" if report.cancelled else "CONCLUÍDA"

        self.query_one("#live-current-line", Static).update(
            f"✓ Varredura {end_status}: {report.total_examined_count} examinados | "
            f"{report.total_clean_count} limpos | {len(report.files_with_alerts)} com alertas "
            f"({total_inj} injection {total_inf} infection)"
        )
        if not self._all_live_findings:
            self.query_one("#finding-detail-bar", Static).update(
                "✓ Nenhum indício de injection ou infection encontrado nos arquivos analisados."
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
            f"[yellow]Trecho:[/yellow] {rich_escape(finding.snippet[:120])}  •  "
            f"[cyan]Revisão:[/cyan] {rich_escape(finding.guidance[:130])}"
        )

    @on(Button.Pressed, "#btn-export-json")
    def handle_export_json(self) -> None:
        if not self.current_report:
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        ok, msg = export_report_json(self.current_report, Path.cwd() / f"relatorio_suiteplay_{stamp}.json")
        self.notify(msg, severity="information" if ok else "error")

    @on(Button.Pressed, "#btn-export-csv")
    def handle_export_csv(self) -> None:
        if not self.current_report:
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        ok, msg = export_report_csv(self.current_report, Path.cwd() / f"relatorio_suiteplay_{stamp}.csv")
        self.notify(msg, severity="information" if ok else "error")

    @on(Button.Pressed, "#btn-table-csv")
    @on(Button.Pressed, "#btn-table-json")
    @on(Button.Pressed, "#btn-table-md")
    @on(Button.Pressed, "#btn-table-txt")
    def handle_table_export(self, event: Button.Pressed) -> None:
        if not self.current_report:
            return
        fmt = event.button.id.removeprefix("btn-table-")
        destination = Path.cwd() / f"tabela_suiteplay_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{fmt}"
        ok, msg = export_infected_summary_table(self.current_report, destination, overwrite=False)
        self.notify(msg, severity="information" if ok else "error")

    def _refresh_rules_table(self) -> None:
        table = self.query_one("#rules-table", DataTable)
        table.clear()
        self._all_loaded_rules = self.rule_store.get_all_rules(only_enabled=False)
        for r in self._all_loaded_rules:
            table.add_row(
                "Sim" if r.enabled else "Não",
                r.id,
                "Nativa" if r.is_builtin else r.source,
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
            self.notify("Informe Código e Padrão/Domínio.", severity="error")
            return

        entry_type = str(self.query_one("#rule-type", Select).value)
        sev_val = str(self.query_one("#rule-severity", Select).value)
        name = self.query_one("#rule-name", Input).value.strip() or rule_id
        source = self.query_one("#rule-source", Input).value.strip() or "Usuário local"
        desc = self.query_one("#rule-desc", Input).value.strip() or "Regra local personalizada."
        notes = self.query_one("#rule-notes", Input).value.strip()

        cat = Category.SUSPICIOUS_LINKS if entry_type in {"domain", "url"} else Category.CUSTOM
        new_rule = RuleDefinition(
            id=rule_id,
            name=name,
            description=desc,
            severity=Severity(sev_val),
            category=cat,
            guidance=notes or "Revise manualmente o endereço/padrão detectado.",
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

        if "Já existe" in msg:
            self.push_screen(
                ConfirmOverwriteModal(f"Sobrescrever a regra '{rule_id}'?"),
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
                self.notify("Regras nativas só podem ser desativadas.", severity="warning")
                return
            self.push_screen(
                ConfirmOverwriteModal(f"Remover regra '{rule.id}'?"),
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
            self.notify("Escolha um arquivo .csv, .md, .txt, .json ou .yaml.", severity="error")
            return
        custom_source = self.query_one("#rule-source", Input).value.strip()
        src_label = custom_source if (custom_source and custom_source != "Usuário local") else None
        added, skipped, _ = self.rule_store.import_rules_from_file(
            Path(raw_path).expanduser(),
            overwrite_existing=False,
            default_source_label=src_label,
        )
        self._refresh_rules_table()
        self.notify(f"{added} link(s)/regra(s) carregado(s), {skipped} já existente(s).", severity="information")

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
            else Path.cwd() / f"regras_personalizadas_suiteplay.{fmt}"
        )
        if dest.exists():
            self.push_screen(
                ConfirmOverwriteModal(f"Sobrescrever '{dest}'?"),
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
