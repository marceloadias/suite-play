"""Interface multiplataforma interativa (TUI) do Suite Play construída com Textual.

Suíte de proteção para skills, IAs e .MD — suiteplay.app
Funciona nativamente em Windows, Linux e macOS.
"""

from __future__ import annotations

import shlex
import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import List, Optional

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
    ProgressBar,
    RichLog,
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
    Finding,
    RuleDefinition,
    ScanConfig,
    ScanReport,
    Severity,
)
from suiteplay.paths import build_paypal_donation_url
from suiteplay.reporter import export_report_csv, export_report_json
from suiteplay.rule_store import RuleStore
from suiteplay.scanner import SkillScanner


def parse_target_input(raw_text: str) -> List[Path]:
    """Interpreta múltiplos caminhos digitados ou arrastados para o campo de entrada."""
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
    """Janela modal multiplataforma para escolher uma Pasta ou um Arquivo."""

    CSS = """
    PathPickerModal {
        align: center middle;
    }
    #picker-dialog {
        width: 85%;
        height: 82%;
        border: thick $primary;
        background: $surface;
        padding: 1 2;
    }
    #picker-tree {
        height: 1fr;
        border: solid $accent;
        margin: 1 0;
    }
    #picker-selected {
        margin-bottom: 1;
    }
    #picker-buttons {
        height: auto;
        align-horizontal: right;
    }
    #picker-buttons Button {
        margin-left: 1;
    }
    """

    def __init__(self, select_directory: bool = True, start_dir: Optional[Path] = None) -> None:
        super().__init__()
        self.select_directory = select_directory
        self.start_dir = (start_dir or Path.cwd()).resolve()
        self.selected_path: Optional[Path] = self.start_dir if select_directory else None

    def compose(self) -> ComposeResult:
        mode_title = (
            "Escolher Pasta para Varredura"
            if self.select_directory
            else "Escolher Arquivo para Varredura"
        )
        with Vertical(id="picker-dialog"):
            yield Label(f"[b]{mode_title}[/b]")
            yield Input(
                value=str(self.start_dir),
                placeholder="Digite um caminho base ou navegue na árvore abaixo...",
                id="picker-root-input",
            )
            yield DirectoryTree(str(self.start_dir), id="picker-tree")
            yield Label(
                f"Selecionado: {self.selected_path or '(clique em um item)'}",
                id="picker-selected",
            )
            with Horizontal(id="picker-buttons"):
                yield Button("Subir Pasta (..)", id="btn-picker-up", variant="default")
                yield Button("Cancelar", id="btn-picker-cancel", variant="warning")
                yield Button("Confirmar Seleção", id="btn-picker-confirm", variant="success")

    @on(DirectoryTree.DirectorySelected, "#picker-tree")
    def handle_dir_selected(self, event: DirectoryTree.DirectorySelected) -> None:
        if self.select_directory:
            self.selected_path = Path(event.path)
            self.query_one("#picker-selected", Label).update(f"Pasta selecionada: {self.selected_path}")

    @on(DirectoryTree.FileSelected, "#picker-tree")
    def handle_file_selected(self, event: DirectoryTree.FileSelected) -> None:
        fpath = Path(event.path)
        if self.select_directory:
            self.selected_path = fpath.parent
            self.query_one("#picker-selected", Label).update(f"Pasta selecionada: {self.selected_path}")
        else:
            self.selected_path = fpath
            self.query_one("#picker-selected", Label).update(f"Arquivo selecionado: {self.selected_path}")

    @on(Button.Pressed, "#btn-picker-up")
    def handle_up(self) -> None:
        parent = self.start_dir.parent
        if parent != self.start_dir:
            self.start_dir = parent
            tree = self.query_one("#picker-tree", DirectoryTree)
            tree.path = str(self.start_dir)
            self.query_one("#picker-root-input", Input).value = str(self.start_dir)
            if self.select_directory:
                self.selected_path = self.start_dir
                self.query_one("#picker-selected", Label).update(f"Pasta selecionada: {self.selected_path}")

    @on(Input.Submitted, "#picker-root-input")
    def handle_root_submitted(self, event: Input.Submitted) -> None:
        candidate = Path(event.value.strip().strip('"')).expanduser()
        if candidate.exists():
            if candidate.is_dir():
                self.start_dir = candidate.resolve()
                self.query_one("#picker-tree", DirectoryTree).path = str(self.start_dir)
                if self.select_directory:
                    self.selected_path = self.start_dir
                    self.query_one("#picker-selected", Label).update(f"Pasta selecionada: {self.selected_path}")
            elif candidate.is_file() and not self.select_directory:
                self.selected_path = candidate.resolve()
                self.dismiss(self.selected_path)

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
    """Modal de confirmação explícita antes de sobrescrever arquivos ou listas existentes."""

    CSS = """
    ConfirmOverwriteModal {
        align: center middle;
    }
    #confirm-box {
        width: 68;
        height: auto;
        border: thick $warning;
        background: $surface;
        padding: 1 2;
    }
    #confirm-actions {
        margin-top: 1;
        height: auto;
        align-horizontal: right;
    }
    #confirm-actions Button {
        margin-left: 1;
    }
    """

    def __init__(self, message: str) -> None:
        super().__init__()
        self.message = message

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm-box"):
            yield Label("[b]Confirmação Necessária[/b]")
            yield Static(self.message)
            with Horizontal(id="confirm-actions"):
                yield Button("Cancelar", id="btn-confirm-no", variant="default")
                yield Button("Sim, Confirmar", id="btn-confirm-yes", variant="warning")

    @on(Button.Pressed, "#btn-confirm-no")
    def on_no(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#btn-confirm-yes")
    def on_yes(self) -> None:
        self.dismiss(True)


class SuitePlayApp(App[None]):
    """Aplicativo TUI principal do Suite Play (suiteplay.app)."""

    TITLE = f"{__app_name__} v{__version__}"
    SUB_TITLE = f"{__app_tagline__} • {__domain__} (100% Local • Sem IA • Sem Execução)"

    BINDINGS = [
        Binding("f5", "start_scan", "Iniciar Varredura"),
        Binding("escape", "cancel_scan", "Cancelar Varredura"),
        Binding("ctrl+q", "quit", "Sair"),
    ]

    CSS = """
    Screen {
        background: $surface;
    }
    #disclaimer-banner {
        background: $warning 18%;
        color: $text;
        border: solid $warning;
        padding: 0 1;
        margin: 0 1;
    }
    #scan-controls {
        height: auto;
        border: round $primary;
        padding: 1;
        margin: 0 1;
    }
    .row {
        height: auto;
        margin-bottom: 1;
    }
    .row Button {
        margin-right: 1;
    }
    #target-input {
        width: 1fr;
    }
    .small-input {
        width: 16;
        margin-right: 1;
    }
    #progress-row {
        height: auto;
        align-vertical: middle;
    }
    #scan-status-label {
        margin-left: 1;
        width: 1fr;
    }
    #summary-cards {
        height: auto;
        border: solid $accent;
        padding: 0 1;
        margin: 0 1;
    }
    #filter-bar {
        height: auto;
        padding: 0 1;
        margin: 1 1 0 1;
    }
    #filter-bar Select {
        width: 28;
        margin-right: 1;
    }
    #filter-name-input {
        width: 1fr;
        margin-right: 1;
    }
    #results-tabs {
        height: 1fr;
        margin: 0 1;
    }
    #alerts-split {
        height: 1fr;
    }
    #alerts-table {
        height: 55%;
        border: solid $error;
    }
    #finding-detail {
        height: 45%;
        border: solid $primary;
        padding: 0 1;
    }
    #clean-table {
        height: 1fr;
        border: solid $success;
    }
    #rules-container {
        height: 1fr;
        padding: 1;
    }
    #rules-table {
        height: 45%;
        border: solid $primary;
        margin-bottom: 1;
    }
    #rule-form {
        height: 55%;
        border: round $accent;
        padding: 1;
    }
    #about-scroll {
        height: 1fr;
        padding: 1 2;
    }
    #paypal-box {
        height: auto;
        border: heavy $success;
        padding: 1 2;
        margin-top: 1;
    }
    #app-footer-bar {
        dock: bottom;
        height: 1;
        background: $primary-darken-2;
        color: $text;
        padding: 0 2;
    }
    """

    def __init__(self, initial_target: Optional[str] = None, data_dir: Optional[Path] = None) -> None:
        super().__init__()
        self.rule_store = RuleStore(data_dir=data_dir)
        self.initial_target = initial_target or str(Path.cwd())
        self.current_report: Optional[ScanReport] = None
        self._cancel_event = threading.Event()
        self._scanning = False
        self._displayed_findings: List[Finding] = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(f"⚠️  {t('app.disclaimer')}", id="disclaimer-banner")

        with TabbedContent(id="main-tabs"):
            with TabPane("🔍 Varredura e Resultados", id="tab-scan"):
                with Vertical(id="scan-controls"):
                    with Horizontal(classes="row"):
                        yield Input(
                            value=self.initial_target,
                            placeholder="Selecione ou arraste e solte pastas/arquivos aqui (separe múltiplos com ;)...",
                            id="target-input",
                        )
                        yield Button("📁 Escolher Pasta", id="btn-pick-folder", variant="primary")
                        yield Button("📄 Escolher Arquivo", id="btn-pick-file", variant="default")
                        yield Button("🧹 Limpar", id="btn-clear-targets", variant="default")

                    with Horizontal(classes="row"):
                        yield Checkbox("Incluir subpastas", value=True, id="chk-subfolders")
                        yield Checkbox(
                            "Ignorar pastas padrão (.git, node_modules, .venv...)",
                            value=True,
                            id="chk-ignore-dirs",
                        )
                        yield Label("Tam. máx (MB):")
                        yield Input(value="2", id="inp-max-mb", classes="small-input")
                        yield Label("Profundidade máx:")
                        yield Input(value="15", id="inp-max-depth", classes="small-input")

                    with Horizontal(id="progress-row"):
                        yield Button("▶ Iniciar varredura (F5)", id="btn-start-scan", variant="success")
                        yield Button("⏹ Cancelar (Esc)", id="btn-cancel-scan", variant="error", disabled=True)
                        yield Button("💾 Exportar JSON", id="btn-export-json", variant="primary", disabled=True)
                        yield Button("📊 Exportar CSV", id="btn-export-csv", variant="primary", disabled=True)
                        yield ProgressBar(total=100, show_eta=False, id="scan-progress")
                        yield Label("Pronto para iniciar varredura local.", id="scan-status-label")

                yield Static(
                    "Resumo: Nenhum arquivo examinado ainda. Selecione uma pasta ou arquivo e clique em 'Iniciar varredura'.",
                    id="summary-cards",
                )

                with Horizontal(id="filter-bar"):
                    yield Select(
                        [
                            ("Todas as severidades", "all"),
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
                            ("Todas as categorias", "all"),
                            ("Links e Domínios Suspeitos", Category.SUSPICIOUS_LINKS.value),
                            ("Prompt Injection e Autoridade", Category.PROMPT_INJECTION.value),
                            ("Credenciais e .env", Category.CREDENTIAL_ACCESS.value),
                            ("Download e Execução", Category.COMMAND_EXECUTION.value),
                            ("Conteúdo Ofuscado", Category.OBFUSCATION.value),
                            ("Referências Sensíveis", Category.SENSITIVE_REFS.value),
                            ("Personalizadas", Category.CUSTOM.value),
                        ],
                        value="all",
                        allow_blank=False,
                        id="sel-filter-category",
                    )
                    yield Input(
                        placeholder="Filtrar por nome ou caminho do arquivo...",
                        id="filter-name-input",
                    )

                with TabbedContent(id="results-tabs"):
                    with TabPane("⚠️ Com alertas (0)", id="pane-with-alerts"):
                        with Vertical(id="alerts-split"):
                            yield DataTable(id="alerts-table", cursor_type="row")
                            yield RichLog(id="finding-detail", wrap=True, highlight=True, markup=True)
                    with TabPane("✅ Sem alertas (0)", id="pane-without-alerts"):
                        yield DataTable(id="clean-table", cursor_type="row")

            with TabPane("🛡️ Fontes de Detecção e Regras", id="tab-rules"):
                with Vertical(id="rules-container"):
                    yield DataTable(id="rules-table", cursor_type="row")
                    with VerticalScroll(id="rule-form"):
                        yield Label(
                            "[b]Adicionar ou Editar Regra / Domínio / URL Suspeita[/b] "
                            "(Armazenado em: " + str(self.rule_store.data_dir) + ")"
                        )
                        with Horizontal(classes="row"):
                            yield Input(placeholder="Código (ex.: USR-DOM-001)", id="rule-id")
                            yield Input(placeholder="Nome curto da regra", id="rule-name")
                            yield Select(
                                [
                                    ("Domínio suspeito", "domain"),
                                    ("URL exata/prefixo", "url"),
                                    ("Expressão Regular (Regex)", "regex"),
                                    ("Texto literal", "literal"),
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
                                value=Severity.MEDIUM.value,
                                allow_blank=False,
                                id="rule-severity",
                            )
                        with Horizontal(classes="row"):
                            yield Input(
                                placeholder="Padrão, domínio ou URL (ex.: collector-malicioso.example)",
                                id="rule-pattern",
                            )
                            yield Input(
                                placeholder="Origem (ex.: Auditoria Interna / CERT.br)",
                                value="Usuário local",
                                id="rule-source",
                            )
                        with Horizontal(classes="row"):
                            yield Input(
                                placeholder="Descrição do motivo da detecção",
                                id="rule-desc",
                            )
                            yield Input(
                                placeholder="Observações / Orientação de revisão",
                                id="rule-notes",
                            )
                        with Horizontal(classes="row"):
                            yield Button("➕ Salvar Regra", id="btn-rule-save", variant="success")
                            yield Button("🔄 Ativar/Desativar Selecionada", id="btn-rule-toggle", variant="warning")
                            yield Button("🗑️ Remover Personalizada", id="btn-rule-delete", variant="error")

                        yield Label("[b]Importar / Exportar Listas (JSON ou CSV) e Plugins[/b]")
                        with Horizontal(classes="row"):
                            yield Input(
                                placeholder="Caminho do arquivo .json ou .csv para importar ou exportar...",
                                id="rule-io-path",
                            )
                            yield Button("📥 Importar Lista", id="btn-rule-import", variant="primary")
                            yield Button("📤 Exportar JSON", id="btn-rule-export-json", variant="default")
                            yield Button("📤 Exportar CSV", id="btn-rule-export-csv", variant="default")
                        yield Static(
                            "🔒 [b]Segurança de Plugins Python:[/b] O suporte a scripts externos em "
                            f"`{self.rule_store.plugins_dir}` permanece [b]DESATIVADO POR PADRÃO[/b]. "
                            "O Suite Play jamais executa código adicionado automaticamente durante a análise.",
                            id="plugin-warning-label",
                        )

            with TabPane("🇧🇷 Sobre e Segurança", id="tab-about"):
                with VerticalScroll(id="about-scroll"):
                    yield Markdown(self._build_about_markdown())
                    with Vertical(id="paypal-box"):
                        yield Label(
                            "[b]🇧🇷 Projeto independente brasileiro, criado por Marcelo Augusto Dias.[/b]"
                        )
                        yield Static(
                            f"Apoie a manutenção open source do {__app_name__} ({__domain__}) via PayPal ({__donation_email__}).\n"
                            "Nenhum dado financeiro é solicitado, coletado ou armazenado por este aplicativo."
                        )
                        with Horizontal(classes="row"):
                            yield Button(
                                "💙 Doar com PayPal (Abrir no Navegador)",
                                id="btn-donate-paypal",
                                variant="success",
                            )
                            yield Input(
                                value=self._get_paypal_url(),
                                id="paypal-url-preview",
                            )

        yield Static(
            f"🇧🇷 {__author_credit__}  |  {__domain__}  |  F5: Iniciar Varredura  •  Esc: Cancelar  •  Ctrl+Q: Sair",
            id="app-footer-bar",
        )

    def on_mount(self) -> None:
        alerts_table = self.query_one("#alerts-table", DataTable)
        alerts_table.add_columns("Arquivo (Qtd)", "Severidade", "Regra", "Linha", "Categoria", "Trecho")

        clean_table = self.query_one("#clean-table", DataTable)
        clean_table.add_columns("Arquivo sem alertas", "Tamanho (bytes)", "Codificação")

        rules_table = self.query_one("#rules-table", DataTable)
        rules_table.add_columns("Ativa", "Código", "Origem", "Tipo", "Severidade", "Nome", "Adicionada em")

        self._refresh_rules_table()

    def _get_paypal_url(self) -> str:
        settings = self.rule_store.load_settings()
        override = settings.get("paypal_official_donation_url", "")
        return build_paypal_donation_url(override_url=override)

    def _build_about_markdown(self) -> str:
        return f"""# {__app_name__} — Versão {__version__}

*{__app_tagline__}*

**{__author_credit__}**

- **Site Oficial:** {__website__}
- **Licença:** {__license__} (Open Source)
- **Execução:** 100% Local e Offline (Windows, Linux e macOS)
- **Diretório Local de Dados:** `{self.rule_store.data_dir}`

## Propósito e Limitações Heurísticas

O **Suite Play** é uma suíte de proteção local para **skills, IAs e arquivos `.MD`** (`SKILL.md`, `AGENTS.md`, `.cursorrules`, `.md`, `.yaml`, `.json`, `.py`, `.js`, `.ts`, etc.), procurando **indícios** de links suspeitos, exfiltração de credenciais, ofuscação Unicode/Base64 e padrões de *prompt injection*.

1. **Não é um veredito definitivo:** Uma detecção indica que um trecho merece revisão humana. Documentações legítimas de segurança podem acionar regras (falso positivo), e ataques inéditos ou sutilmente reescritos podem não acionar regras estáticas (falso negativo).
2. **Garantias de Segurança durante a Varredura:**
   - **Zero IA / Zero Nuvem:** Nenhum arquivo ou trecho é enviado para a internet ou APIs externas.
   - **Zero Execução:** O conteúdo analisado é lido estritamente como texto bruto; scripts, macros ou binários jamais são executados.
   - **Zero Requisições de Rede:** O scanner nunca segue links nem testa URLs encontradas nos arquivos.
   - **Plugins Desativados por Padrão:** Regras personalizadas usam formato declarativo seguro. Scripts Python locais nunca rodam sem aprovação explícita por hash SHA-256 via CLI.
"""

    @on(Button.Pressed, "#btn-pick-folder")
    def on_pick_folder(self) -> None:
        def _after_pick(chosen: Optional[Path]) -> None:
            if chosen:
                self.query_one("#target-input", Input).value = str(chosen)

        self.push_screen(PathPickerModal(select_directory=True), _after_pick)

    @on(Button.Pressed, "#btn-pick-file")
    def on_pick_file(self) -> None:
        def _after_pick(chosen: Optional[Path]) -> None:
            if chosen:
                inp = self.query_one("#target-input", Input)
                current = inp.value.strip()
                if current and Path(current).is_file():
                    inp.value = f"{current}; {chosen}"
                else:
                    inp.value = str(chosen)

        self.push_screen(PathPickerModal(select_directory=False), _after_pick)

    @on(Button.Pressed, "#btn-clear-targets")
    def on_clear_targets(self) -> None:
        self.query_one("#target-input", Input).value = ""

    @on(Button.Pressed, "#btn-start-scan")
    def handle_start_scan_btn(self) -> None:
        self.action_start_scan()

    @on(Button.Pressed, "#btn-cancel-scan")
    def handle_cancel_scan_btn(self) -> None:
        self.action_cancel_scan()

    def action_start_scan(self) -> None:
        if self._scanning:
            return

        raw_targets = self.query_one("#target-input", Input).value
        targets = parse_target_input(raw_targets)
        existing_targets = [p for p in targets if p.exists()]

        if not existing_targets:
            self.notify(
                "Informe ou escolha pelo menos uma pasta ou arquivo válido existente.",
                severity="error",
            )
            return

        try:
            max_mb = float(self.query_one("#inp-max-mb", Input).value.strip() or "2")
            max_depth = int(self.query_one("#inp-max-depth", Input).value.strip() or "15")
        except ValueError:
            self.notify("Valores inválidos para tamanho máximo (MB) ou profundidade.", severity="error")
            return

        config = ScanConfig(
            include_subfolders=self.query_one("#chk-subfolders", Checkbox).value,
            ignore_default_dirs=self.query_one("#chk-ignore-dirs", Checkbox).value,
            max_file_size_bytes=max(1024, int(max_mb * 1024 * 1024)),
            max_depth=max(0, max_depth),
            enable_python_plugins=False,
        )

        self._cancel_event.clear()
        self._scanning = True
        self.query_one("#btn-start-scan", Button).disabled = True
        self.query_one("#btn-cancel-scan", Button).disabled = False
        self.query_one("#btn-export-json", Button).disabled = True
        self.query_one("#btn-export-csv", Button).disabled = True

        pbar = self.query_one("#scan-progress", ProgressBar)
        pbar.update(total=100, progress=0)
        self.query_one("#scan-status-label", Label).update("Descobrindo arquivos elegíveis...")
        self._run_scan_worker(existing_targets, config)

    def action_cancel_scan(self) -> None:
        if self._scanning:
            self._cancel_event.set()
            self.query_one("#scan-status-label", Label).update("Cancelando varredura...")

    @work(thread=True)
    def _run_scan_worker(self, targets: List[Path], config: ScanConfig) -> None:
        scanner = SkillScanner(rule_store=self.rule_store, config=config)

        def _on_progress(current: int, total: int, current_file: str) -> None:
            pct = int((current / max(total, 1)) * 100)
            short_name = Path(current_file).name
            self.call_from_thread(
                self._update_progress_ui,
                pct,
                f"[{current}/{total}] Analisando: {short_name}",
            )

        report = scanner.scan_targets(
            targets=targets,
            progress_callback=_on_progress,
            cancel_event=self._cancel_event,
        )
        self.call_from_thread(self._on_scan_finished, report)

    def _update_progress_ui(self, pct: int, message: str) -> None:
        self.query_one("#scan-progress", ProgressBar).update(total=100, progress=pct)
        self.query_one("#scan-status-label", Label).update(message)

    def _on_scan_finished(self, report: ScanReport) -> None:
        self._scanning = False
        self.current_report = report
        self.query_one("#btn-start-scan", Button).disabled = False
        self.query_one("#btn-cancel-scan", Button).disabled = True
        self.query_one("#btn-export-json", Button).disabled = False
        self.query_one("#btn-export-csv", Button).disabled = False

        pbar = self.query_one("#scan-progress", ProgressBar)
        pbar.update(total=100, progress=100 if not report.cancelled else pbar.progress)

        status_msg = t("scan.cancelled") if report.cancelled else t("scan.completed")
        self.query_one("#scan-status-label", Label).update(status_msg)

        self._render_summary(report)
        self._refresh_result_tables()

    def _render_summary(self, report: ScanReport) -> None:
        sev = report.counts_by_severity()
        cats = report.counts_by_category()
        cat_parts = [f"{t('category.' + k)}: {v}" for k, v in cats.items()]
        cat_line = "  |  ".join(cat_parts) if cat_parts else "Nenhuma violação por categoria"

        summary_text = (
            f"[b]Examinados:[/b] {len(report.examined_files)}   "
            f"[b green]Sem alertas:[/b green] {len(report.files_without_alerts)}   "
            f"[b red]Com alertas:[/b red] {len(report.files_with_alerts)}   "
            f"[b]Ignorados/Binários:[/b] {len(report.skipped_files)}\n"
            f"[b]Indícios por Severidade:[/b] "
            f"Alta: [bold red]{sev['high']}[/bold red] • "
            f"Média: [bold yellow]{sev['medium']}[/bold yellow] • "
            f"Baixa: [cyan]{sev['low']}[/cyan] • "
            f"Informativa: {sev['info']}\n"
            f"[b]Por Categoria:[/b] {cat_line}"
        )
        self.query_one("#summary-cards", Static).update(summary_text)

    @on(Select.Changed, "#sel-filter-severity")
    @on(Select.Changed, "#sel-filter-category")
    @on(Input.Changed, "#filter-name-input")
    def _on_filters_changed(self) -> None:
        self._refresh_result_tables()

    def _refresh_result_tables(self) -> None:
        if self.current_report is None:
            return

        sev_filter = str(self.query_one("#sel-filter-severity", Select).value)
        cat_filter = str(self.query_one("#sel-filter-category", Select).value)
        name_filter = self.query_one("#filter-name-input", Input).value.strip().lower()

        alerts_table = self.query_one("#alerts-table", DataTable)
        clean_table = self.query_one("#clean-table", DataTable)
        detail_log = self.query_one("#finding-detail", RichLog)

        alerts_table.clear()
        clean_table.clear()
        detail_log.clear()
        self._displayed_findings.clear()

        matched_alert_files = 0
        for f_res in self.current_report.files_with_alerts:
            if name_filter and name_filter not in f_res.file_path.lower():
                continue

            file_total_alerts = len(f_res.findings)
            file_counted = False
            for finding in f_res.findings:
                if sev_filter != "all" and finding.severity.value != sev_filter:
                    continue
                if cat_filter != "all" and finding.category.value != cat_filter:
                    continue

                file_counted = True
                self._displayed_findings.append(finding)
                alerts_table.add_row(
                    f"{Path(f_res.file_path).name} ({file_total_alerts})",
                    t(f"severity.{finding.severity.value}"),
                    f"{finding.rule_id} - {finding.rule_name[:32]}",
                    str(finding.line_number or "-"),
                    t(f"category.{finding.category.value}"),
                    finding.snippet[:80],
                )
            if file_counted:
                matched_alert_files += 1

        matched_clean_files = 0
        for f_res in self.current_report.files_without_alerts:
            if name_filter and name_filter not in f_res.file_path.lower():
                continue
            matched_clean_files += 1
            clean_table.add_row(
                f_res.file_path,
                str(f_res.size_bytes),
                f_res.encoding_used,
            )

        tabs = self.query_one("#results-tabs", TabbedContent)
        tabs.get_tab("pane-with-alerts").label = f"⚠️ Com alertas ({matched_alert_files} arq / {len(self._displayed_findings)} indícios)"
        tabs.get_tab("pane-without-alerts").label = f"✅ Sem alertas ({matched_clean_files})"

        if self._displayed_findings:
            self._show_finding_detail(self._displayed_findings[0])
        else:
            detail_log.write("Nenhum alerta corresponde aos filtros atuais.")

    @on(DataTable.RowHighlighted, "#alerts-table")
    @on(DataTable.RowSelected, "#alerts-table")
    def _on_alert_row_selected(self, event: DataTable.RowHighlighted | DataTable.RowSelected) -> None:
        idx = event.cursor_row
        if 0 <= idx < len(self._displayed_findings):
            self._show_finding_detail(self._displayed_findings[idx])

    def _show_finding_detail(self, finding: Finding) -> None:
        detail_log = self.query_one("#finding-detail", RichLog)
        detail_log.clear()
        detail_log.write(f"[bold]Arquivo:[/bold] {finding.file_path}")
        detail_log.write(
            f"[bold]Regra:[/bold] [{finding.rule_id}] {finding.rule_name}  |  "
            f"[bold]Severidade:[/bold] {t('severity.' + finding.severity.value)}  |  "
            f"[bold]Linha:[/bold] {finding.line_number or 'N/D'} (Coluna {finding.column_number or 'N/D'})"
        )
        detail_log.write(f"[bold]Origem da Regra:[/bold] {finding.source}")
        detail_log.write(f"[bold yellow]Trecho Relevante:[/bold yellow] {finding.snippet}")
        detail_log.write(f"[bold]Motivo do Indício:[/bold] {finding.description}")
        detail_log.write(f"[bold cyan]Orientação para Revisão Humana:[/bold cyan] {finding.guidance}")

    @on(Button.Pressed, "#btn-export-json")
    def handle_export_json(self) -> None:
        if not self.current_report:
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        dest = Path.cwd() / f"relatorio_suiteplay_{stamp}.json"
        ok, msg = export_report_json(self.current_report, dest, overwrite=True)
        self.notify(msg, severity="information" if ok else "error")

    @on(Button.Pressed, "#btn-export-csv")
    def handle_export_csv(self) -> None:
        if not self.current_report:
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        dest = Path.cwd() / f"relatorio_suiteplay_{stamp}.csv"
        ok, msg = export_report_csv(self.current_report, dest, overwrite=True)
        self.notify(msg, severity="information" if ok else "error")

    def _refresh_rules_table(self) -> None:
        table = self.query_one("#rules-table", DataTable)
        table.clear()
        self._all_loaded_rules = self.rule_store.get_all_rules(only_enabled=False)
        for r in self._all_loaded_rules:
            status_icon = "✅ Sim" if r.enabled else "⏸️ Não"
            origin = "Nativa" if r.is_builtin else f"Personalizada ({r.source})"
            table.add_row(
                status_icon,
                r.id,
                origin,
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
        name = self.query_one("#rule-name", Input).value.strip()
        entry_type = str(self.query_one("#rule-type", Select).value)
        sev_val = str(self.query_one("#rule-severity", Select).value)
        pattern = self.query_one("#rule-pattern", Input).value.strip()
        source = self.query_one("#rule-source", Input).value.strip() or "Usuário local"
        desc = self.query_one("#rule-desc", Input).value.strip() or "Item adicionado localmente pelo usuário."
        notes = self.query_one("#rule-notes", Input).value.strip()

        if not rule_id or not pattern:
            self.notify("Preencha pelo menos o Código da regra e o Padrão/Domínio.", severity="error")
            return

        cat = Category.SUSPICIOUS_LINKS if entry_type in {"domain", "url"} else Category.CUSTOM
        new_rule = RuleDefinition(
            id=rule_id,
            name=name or rule_id,
            description=desc,
            severity=Severity(sev_val),
            category=cat,
            guidance=notes or "Revise manualmente o item correspondente à sua lista personalizada.",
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
            def _confirm_replace(confirmed: bool) -> None:
                if confirmed:
                    ok2, msg2 = self.rule_store.add_or_update_custom_rule(new_rule, overwrite=True)
                    self._refresh_rules_table()
                    self.notify(msg2, severity="information" if ok2 else "error")

            self.push_screen(
                ConfirmOverwriteModal(f"A regra '{rule_id}' já existe. Deseja sobrescrevê-la?"),
                _confirm_replace,
            )
        else:
            self.notify(msg, severity="error")

    @on(Button.Pressed, "#btn-rule-toggle")
    def handle_rule_toggle(self) -> None:
        table = self.query_one("#rules-table", DataTable)
        idx = table.cursor_row
        if 0 <= idx < len(self._all_loaded_rules):
            rule = self._all_loaded_rules[idx]
            ok, msg = self.rule_store.toggle_rule(rule.id)
            self._refresh_rules_table()
            self.notify(msg, severity="information" if ok else "error")

    @on(Button.Pressed, "#btn-rule-delete")
    def handle_rule_delete(self) -> None:
        table = self.query_one("#rules-table", DataTable)
        idx = table.cursor_row
        if 0 <= idx < len(self._all_loaded_rules):
            rule = self._all_loaded_rules[idx]
            if rule.is_builtin:
                self.notify("Regras nativas não podem ser apagadas, apenas desativadas.", severity="warning")
                return

            def _confirm_del(confirmed: bool) -> None:
                if confirmed:
                    ok, msg = self.rule_store.remove_custom_rule(rule.id)
                    self._refresh_rules_table()
                    self.notify(msg, severity="information" if ok else "error")

            self.push_screen(
                ConfirmOverwriteModal(f"Deseja remover permanentemente a regra personalizada '{rule.id}'?"),
                _confirm_del,
            )

    @on(Button.Pressed, "#btn-rule-import")
    def handle_rule_import(self) -> None:
        raw_path = self.query_one("#rule-io-path", Input).value.strip().strip('"')
        if not raw_path:
            self.notify("Informe o caminho do arquivo .json, .csv ou .yaml para importar.", severity="error")
            return
        src = Path(raw_path).expanduser()
        added, skipped, msgs = self.rule_store.import_rules_from_file(src, overwrite_existing=False)
        self._refresh_rules_table()
        preview = msgs[0] if msgs else ""
        self.notify(
            f"Importação concluída: {added} adicionada(s), {skipped} ignorada(s). {preview}",
            severity="information" if added > 0 else "warning",
        )

    @on(Button.Pressed, "#btn-rule-export-json")
    def handle_rule_export_json(self) -> None:
        self._export_rules_helper("json")

    @on(Button.Pressed, "#btn-rule-export-csv")
    def handle_rule_export_csv(self) -> None:
        self._export_rules_helper("csv")

    def _export_rules_helper(self, fmt: str) -> None:
        raw_path = self.query_one("#rule-io-path", Input).value.strip().strip('"')
        dest = (
            Path(raw_path).expanduser()
            if raw_path
            else Path.cwd() / f"regras_personalizadas_suiteplay.{fmt}"
        )

        def _do_export(overwrite: bool) -> None:
            ok, msg = self.rule_store.export_custom_rules(dest, fmt=fmt, overwrite=overwrite)
            self.notify(msg, severity="information" if ok else "error")

        if dest.exists():
            self.push_screen(
                ConfirmOverwriteModal(f"O arquivo '{dest}' já existe. Deseja sobrescrevê-lo?"),
                lambda confirmed: _do_export(True) if confirmed else None,
            )
        else:
            _do_export(False)

    @on(Button.Pressed, "#btn-donate-paypal")
    def handle_donate_paypal(self) -> None:
        url = self._get_paypal_url()
        try:
            webbrowser.open(url)
            self.notify("Abrindo página oficial de doação do PayPal no seu navegador padrão.", severity="information")
        except Exception:
            self.notify(f"Copie o link oficial de doação: {url}", severity="information")
