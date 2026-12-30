"""Interface de Linha de Comando (CLI) do Suite Play com carregador animado multiplataforma (Rich)
e ponto de entrada para a interface interativa (TUI).

Exemplos:
  suiteplay                         # Abre a interface interativa TUI
  suiteplay scan ./examples         # Executa varredura no terminal com carregador animado
  suiteplay scan ./examples --json relatorio.json --csv relatorio.csv
  suiteplay rules list
  suiteplay rules import ./examples/lista_dominios_exemplo.csv
  suiteplay about
"""

from __future__ import annotations

import argparse
import signal
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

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
from suiteplay.models import Category, RuleDefinition, ScanConfig, Severity
from suiteplay.paths import build_paypal_donation_url
from suiteplay.reporter import export_report_csv, export_report_json
from suiteplay.rule_store import PLUGIN_CONSENT_TOKEN, RuleStore
from suiteplay.scanner import SkillScanner

console = Console()

SEVERITY_COLORS = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim white",
}


def print_banner() -> None:
    title = Text(f"🛡️  {__app_name__} v{__version__}  ({__domain__})", style="bold green")
    subtitle = Text(
        f"{t('app.subtitle')}\n{__author_credit__}",
        style="white",
    )
    body = Text.assemble(title, "\n", subtitle)
    console.print(Panel(body, border_style="green", expand=False))
    console.print(
        Panel(
            f"[yellow]{t('app.disclaimer')}[/yellow]",
            border_style="yellow",
            title="Aviso Importante",
        )
    )


def cmd_scan(args: argparse.Namespace) -> int:
    print_banner()

    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)

    enable_plugins = bool(args.enable_plugins)
    consent_token = ""
    if enable_plugins:
        console.print(
            Panel(
                "[bold red]AVISO DE SEGURANÇA SOBRE PLUGINS PYTHON:[/bold red]\n"
                "Executar plugins Python locais executa código real da sua pasta de plugins durante a varredura.\n"
                f"Para prosseguir, é obrigatório passar `--plugin-consent {PLUGIN_CONSENT_TOKEN}`.",
                border_style="red",
            )
        )
        if args.plugin_consent != PLUGIN_CONSENT_TOKEN:
            console.print("[bold red]Execução abortada:[/bold red] Token explícito de consentimento de plugin ausente.")
            return 2
        consent_token = args.plugin_consent

    config = ScanConfig(
        include_subfolders=not args.no_recursive,
        ignore_default_dirs=not args.no_ignore_dirs,
        max_file_size_bytes=max(1024, int(args.max_size_mb * 1024 * 1024)),
        max_depth=max(0, args.max_depth),
        enable_python_plugins=enable_plugins,
        plugin_confirmation_token=consent_token,
    )

    scanner = SkillScanner(rule_store=store, config=config)
    cancel_event = threading.Event()

    original_sigint = signal.getsignal(signal.SIGINT)

    def _handle_sigint(signum, frame):  # type: ignore[no-untyped-def]
        cancel_event.set()

    signal.signal(signal.SIGINT, _handle_sigint)

    targets = [Path(p).expanduser() for p in args.targets]
    missing = [str(p) for p in targets if not p.exists()]
    for m in missing:
        console.print(f"[yellow]Aviso:[/yellow] Caminho não encontrado e ignorado: {m}")

    valid_targets = [p for p in targets if p.exists()]
    if not valid_targets:
        console.print("[bold red]Erro:[/bold red] Nenhum arquivo ou pasta válida informada para varredura.")
        signal.signal(signal.SIGINT, original_sigint)
        return 2

    # Carregador animado estilo scanner multiplataforma (Windows, Linux e macOS)
    with Progress(
        SpinnerColumn(spinner_name="dots", style="bold green"),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        BarColumn(bar_width=36, complete_style="green", finished_style="bold green"),
        TaskProgressColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        TextColumn("[dim]{task.fields[current_file]}[/dim]"),
        console=console,
        transient=False,
    ) as progress:
        discovered = scanner.discover_files(valid_targets, cancel_event=cancel_event)
        total_files = len(discovered)
        scan_task = progress.add_task(
            "Suite Play escaneando...",
            total=max(total_files, 1),
            current_file="Preparando...",
        )

        delay_sec = max(0.0, args.loader_delay_ms / 1000.0)

        def _on_progress(idx: int, total: int, fpath: str) -> None:
            short = Path(fpath).name
            progress.update(
                scan_task,
                completed=idx,
                total=max(total, 1),
                current_file=f"→ {short}",
            )
            if delay_sec > 0:
                time.sleep(delay_sec)

        report = scanner.scan_targets(
            targets=valid_targets,
            progress_callback=_on_progress,
            cancel_event=cancel_event,
        )
        if total_files == 0:
            progress.update(scan_task, completed=1, current_file="Nenhum arquivo elegível encontrado.")
        elif not report.cancelled:
            progress.update(scan_task, completed=total_files, current_file="Concluído ✓")
        else:
            progress.update(scan_task, current_file="Cancelado pelo usuário (Ctrl+C)")

    signal.signal(signal.SIGINT, original_sigint)

    if report.cancelled:
        console.print(f"\n[bold yellow]⚠ {t('scan.cancelled')}[/bold yellow] Exibindo resultados parciais:")

    sev_filter = args.severity.lower() if args.severity else "all"
    cat_filter = args.category.lower() if args.category else "all"
    name_filter = args.filter_name.lower() if args.filter_name else ""

    summary_table = Table(title="Resumo da Varredura — Suite Play", show_header=True, header_style="bold magenta")
    summary_table.add_column("Métrica", style="bold")
    summary_table.add_column("Quantidade", justify="right")
    summary_table.add_row("Total de arquivos examinados", str(len(report.examined_files)))
    summary_table.add_row("Arquivos SEM alertas", f"[green]{len(report.files_without_alerts)}[/green]")
    summary_table.add_row("Arquivos COM alertas", f"[red]{len(report.files_with_alerts)}[/red]")
    summary_table.add_row("Arquivos ignorados (binários / limite de tamanho)", str(len(report.skipped_files)))

    sev_counts = report.counts_by_severity()
    summary_table.add_row(
        "Violações por severidade",
        f"Alta: [bold red]{sev_counts['high']}[/bold red] | "
        f"Média: [bold yellow]{sev_counts['medium']}[/bold yellow] | "
        f"Baixa: [cyan]{sev_counts['low']}[/cyan] | "
        f"Informativa: {sev_counts['info']}",
    )
    cat_counts = report.counts_by_category()
    cat_str = ", ".join(f"{t('category.' + k)}: {v}" for k, v in cat_counts.items()) or "Nenhuma"
    summary_table.add_row("Violações por categoria", cat_str)
    console.print()
    console.print(summary_table)

    clean_files = [
        f for f in report.files_without_alerts if (not name_filter or name_filter in f.file_path.lower())
    ]
    clean_table = Table(
        title=f"✅ Arquivos Sem Alertas ({len(clean_files)})",
        header_style="bold green",
    )
    clean_table.add_column("Caminho do Arquivo", style="green")
    clean_table.add_column("Tamanho (bytes)", justify="right")
    clean_table.add_column("Codificação")
    for cf in clean_files:
        clean_table.add_row(cf.file_path, str(cf.size_bytes), cf.encoding_used)
    if clean_files:
        console.print()
        console.print(clean_table)

    console.print()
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

        file_table = Table(
            title=f"⚠️  COM ALERTAS: {af.file_path} ({len(filtered_findings)} indício(s) exibido(s) de {len(af.findings)})",
            header_style="bold red",
            show_lines=True,
        )
        file_table.add_column("Regra", style="bold", width=14)
        file_table.add_column("Severidade", width=12)
        file_table.add_column("Linha", justify="right", width=7)
        file_table.add_column("Trecho e Explicação Heurística")

        for fn in filtered_findings:
            sev_style = SEVERITY_COLORS.get(fn.severity, "white")
            detail_block = (
                f"[bold]{fn.rule_name}[/bold] ([dim]{t('category.' + fn.category.value)} • {fn.source}[/dim])\n"
                f"[yellow]Trecho:[/yellow] {fn.snippet}\n"
                f"[white]Motivo:[/white] {fn.description}\n"
                f"[cyan]Revisão:[/cyan] {fn.guidance}"
            )
            file_table.add_row(
                fn.rule_id,
                f"[{sev_style}]{t('severity.' + fn.severity.value)}[/{sev_style}]",
                str(fn.line_number or "-"),
                detail_block,
            )
        console.print(file_table)

    if not report.files_with_alerts:
        console.print("[bold green]✓ Nenhum indício suspeito foi detectado pelas regras ativas![/bold green]")

    if args.json:
        ok, msg = export_report_json(report, Path(args.json).expanduser(), overwrite=True)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")

    if args.csv:
        ok, msg = export_report_csv(report, Path(args.csv).expanduser(), overwrite=True)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")

    console.print(f"\n[dim]🇧🇷 {__author_credit__} • {__website__}[/dim]")
    return 1 if (args.fail_on_alerts and len(report.files_with_alerts) > 0) else 0


def cmd_rules(args: argparse.Namespace) -> int:
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)
    sub = args.rules_action

    if sub == "list":
        rules = store.get_all_rules(only_enabled=False)
        table = Table(
            title=f"Regras e Fontes de Detecção ({len(rules)}) — Dados em: {store.data_dir}",
            header_style="bold cyan",
        )
        table.add_column("Ativa")
        table.add_column("Código", style="bold")
        table.add_column("Tipo")
        table.add_column("Severidade")
        table.add_column("Origem")
        table.add_column("Nome")
        for r in rules:
            table.add_row(
                "Sim" if r.enabled else "Não",
                r.id,
                r.entry_type,
                t(f"severity.{r.severity.value}"),
                "Nativa" if r.is_builtin else r.source,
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
            guidance=args.notes or "Revise manualmente o trecho correspondente à regra personalizada.",
            pattern=args.pattern,
            entry_type=args.type,
            notes=args.notes,
            source=args.source,
            is_builtin=False,
        )
        ok, msg = store.add_or_update_custom_rule(rule, overwrite=args.overwrite)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    if sub == "toggle":
        ok, msg = store.toggle_rule(args.id)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    if sub == "remove":
        ok, msg = store.remove_custom_rule(args.id)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    if sub == "import":
        added, skipped, msgs = store.import_rules_from_file(
            Path(args.file).expanduser(),
            overwrite_existing=args.overwrite,
            default_source_label=args.source,
        )
        for m in msgs:
            console.print(m)
        console.print(f"[bold]Resumo da importação:[/bold] {added} adicionada(s), {skipped} ignorada(s).")
        return 0 if added > 0 or skipped == 0 else 1

    if sub == "export":
        dest = Path(args.file).expanduser()
        ok, msg = store.export_custom_rules(dest, fmt=args.format, overwrite=args.overwrite)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    if sub == "plugins":
        plugins = store.list_available_plugins()
        console.print(f"[bold]Pasta local de plugins:[/bold] {store.plugins_dir}")
        if not plugins:
            console.print("Nenhum script `.py` encontrado na pasta de plugins.")
            return 0
        for p in plugins:
            status = "[green]APROVADO[/green]" if p["approved"] else "[yellow]BLOQUEADO (Padrão)[/yellow]"
            console.print(f"- {p['name']} | {status} | SHA-256: {p['sha256']}")
        return 0

    if sub == "approve-plugin":
        ok, msg = store.approve_plugin(args.filename, args.consent)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
        return 0 if ok else 1

    return 0


def cmd_about(args: argparse.Namespace) -> int:
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)
    settings = store.load_settings()
    paypal_url = build_paypal_donation_url(settings.get("paypal_official_donation_url", ""))

    info = (
        f"[bold green]{__app_name__} v{__version__}[/bold green] — [italic]{__app_tagline__}[/italic]\n"
        f"[bold]{__author_credit__}[/bold]\n\n"
        f"• Site Oficial: {__website__}\n"
        f"• Licença: {__license__}\n"
        f"• Diretório local de dados: {store.data_dir}\n"
        f"• Modo de operação: 100% Local, Offline, Sem IA e Sem Execução de alvos.\n"
        f"• Doação PayPal ({__donation_email__}):\n  {paypal_url}\n"
        "  (Nenhum dado de pagamento é coletado ou armazenado pelo aplicativo.)"
    )
    console.print(Panel(info, title=f"Sobre o {__app_name__}", border_style="green"))
    if args.open_donate:
        webbrowser.open(paypal_url)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="suiteplay",
        description=f"{__app_name__} ({__domain__}) — {__app_tagline__}. {__author_credit__}",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    parser.add_argument("--data-dir", help="Sobrescreve o diretório local de dados/regras.")

    subparsers = parser.add_subparsers(dest="command")

    ui_parser = subparsers.add_parser("ui", help="Abre a interface interativa multiplataforma (TUI).")
    ui_parser.add_argument("target", nargs="?", help="Pasta ou arquivo inicial opcional.")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Executa varredura heurística por linha de comando com carregador animado.",
    )
    scan_parser.add_argument("targets", nargs="+", help="Pastas ou arquivos a examinar.")
    scan_parser.add_argument("--no-recursive", action="store_true", help="Não incluir subpastas.")
    scan_parser.add_argument(
        "--no-ignore-dirs",
        action="store_true",
        help="Não ignorar pastas padrão (.git, node_modules, .venv, __pycache__).",
    )
    scan_parser.add_argument(
        "--max-size-mb",
        type=float,
        default=2.0,
        help="Limite máximo de tamanho por arquivo em MB (padrão: 2.0).",
    )
    scan_parser.add_argument(
        "--max-depth",
        type=int,
        default=15,
        help="Profundidade máxima de subpastas (padrão: 15).",
    )
    scan_parser.add_argument(
        "--loader-delay-ms",
        type=int,
        default=25,
        help="Atraso visual opcional em ms no carregador por arquivo (padrão: 25ms; use 0 em CI).",
    )
    scan_parser.add_argument(
        "--severity",
        choices=["info", "low", "medium", "high"],
        help="Filtra exibição de alertas por severidade.",
    )
    scan_parser.add_argument(
        "--category",
        choices=[c.value for c in Category],
        help="Filtra exibição de alertas por categoria.",
    )
    scan_parser.add_argument("--filter-name", help="Filtra resultados pelo nome/caminho do arquivo.")
    scan_parser.add_argument("--json", help="Exporta relatório local em JSON para o caminho indicado.")
    scan_parser.add_argument("--csv", help="Exporta relatório local em CSV para o caminho indicado.")
    scan_parser.add_argument(
        "--fail-on-alerts",
        action="store_true",
        help="Retorna código de saída 1 caso algum arquivo apresente alertas (útil para CI/pre-commit).",
    )
    scan_parser.add_argument(
        "--enable-plugins",
        action="store_true",
        help="Ativa plugins Python previamente aprovados (DESATIVADO por padrão).",
    )
    scan_parser.add_argument(
        "--plugin-consent",
        default="",
        help=f"Token explícito obrigatório ao usar --enable-plugins ({PLUGIN_CONSENT_TOKEN}).",
    )

    rules_parser = subparsers.add_parser("rules", help="Administra listas de domínios e regras personalizadas.")
    rules_sub = rules_parser.add_subparsers(dest="rules_action", required=True)

    rules_sub.add_parser("list", help="Lista todas as regras nativas e personalizadas.")

    add_p = rules_sub.add_parser("add", help="Adiciona um domínio, URL ou regra personalizada.")
    add_p.add_argument("--id", required=True, help="Código único da regra (ex.: USR-001).")
    add_p.add_argument("--name", help="Nome descritivo da regra.")
    add_p.add_argument(
        "--type",
        choices=["domain", "url", "regex", "literal"],
        default="domain",
        help="Tipo do padrão (padrão: domain).",
    )
    add_p.add_argument("--pattern", required=True, help="Domínio, URL, texto ou expressão regular.")
    add_p.add_argument(
        "--severity",
        choices=["info", "low", "medium", "high"],
        default="medium",
        help="Severidade do alerta (padrão: medium).",
    )
    add_p.add_argument(
        "--description",
        default="Item personalizado cadastrado localmente.",
        help="Descrição do motivo da detecção.",
    )
    add_p.add_argument("--notes", default="", help="Observações e orientação de revisão.")
    add_p.add_argument("--source", default="Usuário local", help="Origem da regra ou lista.")
    add_p.add_argument("--overwrite", action="store_true", help="Confirma atualização se o código já existir.")

    tog_p = rules_sub.add_parser("toggle", help="Ativa ou desativa uma regra pelo código.")
    tog_p.add_argument("id", help="Código da regra (ex.: SP-LNK-003 ou USR-001).")

    rem_p = rules_sub.add_parser("remove", help="Remove uma regra personalizada pelo código.")
    rem_p.add_argument("id", help="Código da regra personalizada.")

    imp_p = rules_sub.add_parser("import", help="Importa lista/regras locais de arquivo JSON, CSV ou YAML.")
    imp_p.add_argument("file", help="Caminho do arquivo local a importar.")
    imp_p.add_argument("--source", help="Rótulo de origem dos dados importados.")
    imp_p.add_argument("--overwrite", action="store_true", help="Confirma sobrescrita de IDs duplicados.")

    exp_p = rules_sub.add_parser("export", help="Exporta regras personalizadas para JSON ou CSV.")
    exp_p.add_argument("file", help="Caminho do arquivo de destino.")
    exp_p.add_argument("--format", choices=["json", "csv"], default="json", help="Formato (json ou csv).")
    exp_p.add_argument("--overwrite", action="store_true", help="Confirma sobrescrita se o arquivo existir.")

    rules_sub.add_parser("plugins", help="Lista plugins Python presentes na pasta local (sem executá-los).")

    app_plg = rules_sub.add_parser("approve-plugin", help="Aprova explicitamente um plugin Python local por SHA-256.")
    app_plg.add_argument("filename", help="Nome do arquivo .py dentro da pasta plugins.")
    app_plg.add_argument("--consent", required=True, help=f"Informe '{PLUGIN_CONSENT_TOKEN}'.")

    about_parser = subparsers.add_parser("about", help="Exibe informações do projeto, licença e link de doação.")
    about_parser.add_argument(
        "--open-donate",
        action="store_true",
        help="Abre o link oficial de doação do PayPal no navegador.",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command in (None, "ui"):
        from suiteplay.tui import SuitePlayApp

        target = getattr(args, "target", None)
        data_dir = Path(args.data_dir) if args.data_dir else None
        app = SuitePlayApp(initial_target=target, data_dir=data_dir)
        app.run()
        return 0

    if args.command == "scan":
        return cmd_scan(args)

    if args.command == "rules":
        return cmd_rules(args)

    if args.command == "about":
        return cmd_about(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
