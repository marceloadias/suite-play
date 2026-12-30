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
import hashlib
import json
import os
import signal
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Callable, Deque, Dict, List, Optional

from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape as rich_escape
from rich.panel import Panel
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
from suiteplay.rule_store import PLUGIN_CONSENT_TOKEN, RuleStore, normalize_link_exception
from suiteplay.scanner import SkillScanner, format_audit_progress_line

console = Console(highlight=False, soft_wrap=True)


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

SEVERITY_COLORS = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim white",
}


def _start_esc_key_watcher(cancel_event: threading.Event, stop_watcher: threading.Event) -> Optional[threading.Thread]:
    """Monitora a tecla ESC (\x1b) de forma não bloqueante e multiplataforma (stdlib pura, sem ctypes)."""
    if not sys.stdin or not sys.stdin.isatty():
        return None

    def _watch_windows() -> None:
        try:
            import msvcrt
        except ImportError:
            return
        while not stop_watcher.is_set() and not cancel_event.is_set():
            if msvcrt.kbhit():
                ch = msvcrt.getch()
                if ch == b"\x1b":
                    cancel_event.set()
                    return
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
                        cancel_event.set()
                        return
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
        return "Mapeando arquivos: total ainda desconhecido"
    done = max(0, min(done, total))
    percent = round(done * 100 / total)
    filled = round(done * width / total)
    return f"Progresso: {'|' * filled}{'.' * (width - filled)} {percent:3d}% ({done}/{total})"


def _result_status(result: FileScanResult) -> str:
    if result.is_frozen:
        return "CONGELADO"
    if result.has_findings:
        return "ALERTA"
    return "OK"


def _live_result_line(result: FileScanResult) -> str:
    name = Path(result.file_path).name
    if len(name) > 28:
        name = "..." + name[-25:]
    return f"[{_result_status(result)}] {name} ({result.injection_count} injection, {result.infection_count} infection)"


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
    inv_table.add_column("Tipo", ratio=4)
    inv_table.add_column("Encontrados", justify="right", width=11)
    inv_table.add_column("Analisados", justify="right", width=10)
    inv_table.add_column("Limpos", justify="right", style="green", width=8)
    inv_table.add_column("Com Alertas", justify="right", style="bold red", width=11)
    inv_table.add_column("Inj / Inf", justify="right", style="yellow", width=11)

    short_names = {
        "skills_ai": "Skills/IA",
        ".md": "Markdown",
        ".txt": "Texto",
        ".yaml/.yml": "YAML",
        ".json": "JSON",
        ".py": "Python",
        ".js/.ts": "JS/TS",
        "outros": "Outros",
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
        if st.found > 0 or key in {"skills_ai", ".md", ".py", ".js/.ts", ".json", ".yaml/.yml", ".txt"}:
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

    renderables: List[object] = [inv_table]
    if progress_line:
        renderables.append(Text(progress_line, style="bold cyan"))

    # Tabela Fixa de Resultados (aparece e cresce no topo à medida que algo é encontrado!)
    if live_findings and show_findings:
        res_table = Table(
            title=f"⚠ Resultados Encontrados até Agora ({total_findings_count} indício(s) — exibindo últimos {len(live_findings)})",
            header_style="bold red",
            border_style="red",
            expand=True,
            pad_edge=False,
        )
        res_table.add_column("Arquivo", style="bold", ratio=2)
        res_table.add_column("Linha", justify="right", width=6)
        res_table.add_column("Tipo", width=10)
        res_table.add_column("Severidade", width=11)
        res_table.add_column("Regra", width=11)
        res_table.add_column("Trecho", ratio=4)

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
        log_lines = list(rolling_lines)
        if active_line:
            log_lines.append(f"[bold cyan]{rich_escape(active_line)}[/bold cyan]")
        scanner_body = "\n".join(log_lines) if log_lines else "[dim]Iniciando scanner...[/dim]"
        renderables.append(
            Panel(
                Text.from_markup(scanner_body),
                title="Scanner Linha por Linha (ESC para parar)",
                border_style="green",
                padding=(0, 1),
            )
        )
    return Group(*renderables)


def cmd_scan(
    args: argparse.Namespace,
    report_callback: Optional[Callable[[ScanReport], None]] = None,
    prompt_save_table: bool = True,
) -> int:
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)

    enable_plugins = bool(args.enable_plugins)
    consent_token = ""
    if enable_plugins:
        if args.plugin_consent != PLUGIN_CONSENT_TOKEN:
            console.print(
                f"[bold red]Bloqueado:[/bold red] Plugins exigem `--plugin-consent {PLUGIN_CONSENT_TOKEN}`."
            )
            return 2
        consent_token = args.plugin_consent

    # Se nenhum alvo for passado na CLI, inicia automaticamente varrendo o SO do usuário!
    full_system = bool(args.full_system) or not bool(args.targets)
    if not full_system and not store.is_full_os_baseline_completed()[0]:
        console.print("[yellow]🔒 Regra de Segurança Suite Play: conclua primeiro `suiteplay scan --full-system` para liberar arquivos e pastas individuais.[/yellow]")
        return 2
    max_bytes = int(args.max_size_mb * 1024 * 1024) if args.max_size_mb and args.max_size_mb > 0 else 0

    config = ScanConfig(
        include_subfolders=True if full_system else (not args.no_recursive),
        ignore_default_dirs=not args.no_ignore_dirs,
        max_file_size_bytes=max_bytes,
        max_depth=max(40, args.max_depth) if full_system else max(0, args.max_depth),
        full_system_mode=full_system,
        auto_freeze_suspicious=not args.no_freeze,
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

    if full_system:
        valid_targets = get_system_scan_roots()
        scope_desc = "SO do Usuário (" + ", ".join(str(r) for r in valid_targets) + ") [background — demora mais]"
    else:
        targets = [Path(p).expanduser() for p in (args.targets or [])]
        for m in [str(p) for p in targets if not p.exists()]:
            console.print(f"[yellow]! Ignorado (não encontrado):[/yellow] {rich_escape(m)}")
        valid_targets = [p for p in targets if p.exists()]
        if not valid_targets:
            console.print("[bold red]Erro:[/bold red] Nenhum caminho válido encontrado.")
            signal.signal(signal.SIGINT, original_sigint)
            return 2
        scope_desc = " ".join(str(p) for p in valid_targets)

    is_tty = _supports_live_terminal()
    progress_log = Path(args.progress_log).expanduser() if args.progress_log else None
    if progress_log is not None:
        try:
            with progress_log.open("a", encoding="utf-8") as log:
                log.write(json.dumps({"event": "start", "scope": scope_desc}, ensure_ascii=False) + "\n")
        except OSError as exc:
            console.print(f"[bold red]Erro no log de progresso:[/bold red] {rich_escape(str(exc))}")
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
            console.print(f"[yellow]Log de progresso interrompido:[/yellow] {rich_escape(str(exc))}")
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
        if now - last_logged_at >= 2 or done == total:
            _log_progress("scan", done=done, total=total, percent=round(done * 100 / total) if total else 0)
            last_logged_at = now

    sev_filter = args.severity.lower() if args.severity else "all"
    cat_filter = args.category.lower() if args.category else "all"
    name_filter = args.filter_name.lower() if args.filter_name else ""

    live_stats = create_empty_group_stats()
    live_findings_deque: Deque[Finding] = collections.deque(maxlen=8)
    total_live_findings = 0
    rolling_scanner_lines: Deque[str] = collections.deque(maxlen=5 if is_tty and console.height < 30 else 10)
    active_line_str = "→ preparando Etapa 1..."
    stage_title = f"Suite Play v{__version__} — [Etapa 1/2] Mapeando arquivos em {rich_escape(scope_desc)}"
    progress_line = _overall_progress_line(0, 0)
    mapped_count = 0
    scanned_count = 0

    esc_watcher = _start_esc_key_watcher(cancel_event, stop_esc_watcher)

    if is_tty:
        last_refresh = 0.0
        with Live(
            _build_live_dashboard(
                stage_title,
                live_stats,
                live_findings_deque,
                total_live_findings,
                rolling_scanner_lines,
                active_line_str,
                progress_line=progress_line,
                show_findings=console.height >= 35,
            ),
            console=console,
            refresh_per_second=12,
            transient=False,
        ) as live:

            def _refresh_now(force: bool = False) -> None:
                nonlocal last_refresh
                now = time.monotonic()
                if not force and (now - last_refresh) < 0.06:
                    return
                last_refresh = now
                live.update(
                    _build_live_dashboard(
                        stage_title,
                        live_stats,
                        live_findings_deque,
                        total_live_findings,
                        rolling_scanner_lines,
                        active_line_str,
                        progress_line=progress_line,
                        show_findings=console.height >= 35,
                    )
                )

            def _on_disc(count: int, g_stats: Dict[str, GroupStats], latest: str) -> None:
                nonlocal live_stats, active_line_str, mapped_count, progress_line
                live_stats = g_stats
                mapped_count = count
                progress_line = f"Mapeando arquivos: {count} encontrados (total ainda desconhecido)"
                _log_mapping(count)
                active_line_str = f"→ [Etapa 1/2] {count} arquivos encontrados no SO ({Path(latest).name}) — ESC p/ parar"
                _refresh_now(force=False)

            def _on_fprog(fpath: str, pct: int, inj: int, inf: int) -> None:
                nonlocal stage_title, active_line_str, progress_line
                stage_title = f"Suite Play v{__version__} — [Etapa 2/2] Analisando {rich_escape(scope_desc)} (ESC p/ parar)"
                progress_line = _overall_progress_line(scanned_count, mapped_count)
                if pct < 100:
                    active_line_str = "→ " + format_audit_progress_line(Path(fpath).name, pct, inj, inf)
                    _refresh_now(force=False)

            def _on_ffin(res: FileScanResult) -> None:
                nonlocal total_live_findings, active_line_str, scanned_count, progress_line
                scanned_count += 1
                progress_line = _overall_progress_line(scanned_count, mapped_count)
                _log_result(scanned_count, mapped_count)
                if res.skipped or res.error:
                    _refresh_now(force=True)
                    return
                if name_filter and name_filter not in res.file_path.lower():
                    _refresh_now(force=False)
                    return
                inj = res.injection_count
                inf = res.infection_count
                line_done = _live_result_line(res)
                color = "bold red" if (inj + inf) > 0 else "bright_green"
                rolling_scanner_lines.append(f"[{color}]→ {rich_escape(line_done)}[/{color}]")

                for fn in res.findings:
                    if (sev_filter == "all" or fn.severity.value == sev_filter) and (
                        cat_filter == "all" or fn.category.value == cat_filter
                    ):
                        total_live_findings += 1
                        live_findings_deque.append(fn)

                active_line_str = ""
                _refresh_now(force=True)

            report = scanner.scan_targets(
                targets=valid_targets,
                cancel_event=cancel_event,
                live_result_callback=_on_ffin,
                file_progress_callback=_on_fprog,
                discovery_callback=_on_disc,
            )
            live_stats = report.group_stats
            end_tag = "PARADO PELO USUÁRIO (ESC)" if report.cancelled else "CONCLUÍDO"
            stage_title = f"Suite Play v{__version__} — [{end_tag}] {rich_escape(scope_desc)}"
            active_line_str = ""
            progress_line = _overall_progress_line(scanned_count, mapped_count)
            _refresh_now(force=True)
    else:
        # Modo não-TTY (CI, pipes e testes automatizados): saída enxuta sequencial das etapas
        console.print(f"→ [Etapa 1/2] Mapeando arquivos: {rich_escape(scope_desc)}")
        stage2_printed = False
        last_discovery_notice = 0.0
        last_scan_notice = 0.0

        def _on_ffin_plain(res: FileScanResult) -> None:
            nonlocal stage2_printed, scanned_count, last_scan_notice
            scanned_count += 1
            _log_result(scanned_count, mapped_count)
            if not stage2_printed:
                stage2_printed = True
                found_label = "arquivo encontrado" if mapped_count == 1 else "arquivos encontrados"
                console.print(f"→ [Etapa 2/2] {mapped_count} {found_label}. Varrendo linha por linha:")
            if res.skipped or res.error:
                return
            if name_filter and name_filter not in res.file_path.lower():
                return
            inj = res.injection_count
            inf = res.infection_count
            line_str = format_audit_progress_line(Path(res.file_path).name, 100, inj, inf)
            line_str += f" [{_result_status(res)}]"
            style = "bold red" if (inj + inf) > 0 else "bright_green"
            console.print(f"[{style}]→ {rich_escape(line_str)}[/{style}]")
            now = time.monotonic()
            if now - last_scan_notice >= 2 or scanned_count == mapped_count:
                console.print(_overall_progress_line(scanned_count, mapped_count))
                last_scan_notice = now

        def _on_disc_plain(_c: int, g_stats: Dict[str, GroupStats], _l: str) -> None:
            nonlocal live_stats, last_discovery_notice, mapped_count
            live_stats = g_stats
            mapped_count = _c
            _log_mapping(_c)
            now = time.monotonic()
            if _c == 1 or now - last_discovery_notice >= 2:
                noun = "arquivo mapeado" if _c == 1 else "arquivos mapeados"
                console.print(f"→ [Etapa 1/2] {_c} {noun} (ESC para parar).")
                last_discovery_notice = now

        report = scanner.scan_targets(
            targets=valid_targets,
            cancel_event=cancel_event,
            live_result_callback=_on_ffin_plain,
            discovery_callback=_on_disc_plain,
        )
        console.print(_overall_progress_line(scanned_count, mapped_count))
        # Exibe a tabela consolidada dos tipos encontrados
        console.print(
            _build_live_dashboard(
                f"Suite Play v{__version__} — Inventário e Resultados",
                report.group_stats,
                collections.deque(report.all_findings[:8]),
                len(report.all_findings),
                collections.deque(),
                "",
                include_scanner_box=False,
            )
        )

    stop_esc_watcher.set()
    _log_progress("summary", cancelled=report.cancelled, examined=report.total_examined_count,
                  clean=report.total_clean_count, alerts=len(report.files_with_alerts),
                  frozen=sum(item.is_frozen for item in report.files_with_alerts))
    for found in report.files_with_alerts:
        _log_progress("found", path=found.file_path, status=_result_status(found),
                      injection=found.injection_count, infection=found.infection_count)
    if esc_watcher is not None:
        esc_watcher.join(timeout=0.3)
    signal.signal(signal.SIGINT, original_sigint)
    if full_system and not report.cancelled and report.total_examined_count > 0:
        store.mark_full_os_baseline_completed()
    if report_callback is not None:
        report_callback(report)

    if report.cancelled:
        console.print(f"[bold yellow]! {t('scan.cancelled')} (ESC/Ctrl+C)[/bold yellow]")

    total_inj = sum(v.injections for v in report.group_stats.values())
    total_inf = sum(v.infections for v in report.group_stats.values())

    console.print(
        f"\n[bold]Resumo:[/bold] {report.total_examined_count} examinados | "
        f"[bright_green]{report.total_clean_count} sem alertas[/bright_green] | "
        f"[bold red]{len(report.files_with_alerts)} com alertas[/bold red] "
        f"({total_inj} injection, {total_inf} infection)"
    )
    console.print("[dim]Aviso heurístico: detecções são indícios para revisão humana, não confirmação definitiva.[/dim]")

    if report.files_with_alerts:
        summary = Table(title="Tabela consolidada de itens suspeitos / congelados", expand=True)
        for header in ("Arquivo original", "Status", "Injection", "Infection", "Severidade máx.", "Regras"):
            summary.add_column(header)
        for item in report.files_with_alerts:
            summary.add_row(rich_escape(item.file_path), "CONGELADO" if item.is_frozen else "ALERTA",
                            str(item.injection_count), str(item.infection_count),
                            item.highest_severity.value if item.highest_severity else "-",
                            rich_escape(", ".join(sorted({f.rule_id for f in item.findings}))))
        console.print(summary)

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
                f"    [dim]Trecho:[/dim]  {rich_escape(fn.snippet)}\n"
                f"    [dim]Revisão:[/dim] {rich_escape(fn.guidance)}"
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
            if input("Deseja salvar esta tabela agora? [s/N] ").strip().lower() in {"s", "sim"}:
                table_path = input("Caminho do CSV (vazio = tabela_suiteplay.csv): ").strip() or "tabela_suiteplay.csv"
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
            title=f"Regras e Fontes de Detecção ({len(rules)}) — {store.data_dir}",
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
        f"• Site Oficial: {__website__}\n"
        f"• Licença: {__license__}\n"
        f"• Diretório local de dados: {store.data_dir}\n"
        f"• Modo de operação: Leitura integral 100% Local, Offline, Sem IA e Sem Execução.\n"
        f"• Doação PayPal ({__donation_email__}):\n  {paypal_url}"
    )
    console.print(Panel(info, title=f"Sobre o {__app_name__}", border_style="green"))
    if args.open_donate:
        webbrowser.open(paypal_url)
    return 0


def cmd_exceptions(args: argparse.Namespace) -> int:
    store = RuleStore(data_dir=Path(args.data_dir) if args.data_dir else None)
    if args.exceptions_action == "list":
        table = Table(title="Exceções de links (escopo exato)")
        for name in ("ID", "Tipo", "Domínio ou URL", "Motivo"):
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
    parser.add_argument("--data-dir", help="Sobrescreve o diretório local de dados/regras.")
    parser.add_argument("--progress-log", help="Grava contagens durante a varredura e, ao final, somente os itens com alerta em JSONL.")

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("menu", help="Abre o menu principal de texto (sem botões).")
    subparsers.add_parser("mcp", help="Inicia o servidor MCP local via stdio (auditoria sem congelamento).")

    watch_parser = subparsers.add_parser("watch", help="Monitora automaticamente novos arquivos em downloads e pastas de skills.")
    watch_sub = watch_parser.add_subparsers(dest="watch_action", required=True)
    for action in ("list", "status", "stop"):
        watch_sub.add_parser(action)
    for action in ("add", "remove"):
        watch_sub.add_parser(action).add_argument("path", help="Diretório a monitorar.")
    watch_run = watch_sub.add_parser("run", help="Monitora continuamente neste terminal até Ctrl+C ou watch stop.")
    watch_run.add_argument("--interval", type=float, default=5.0, help="Segundos entre verificações (padrão: 5).")
    watch_run.add_argument("--freeze", action="store_true", help="Congela automaticamente somente quando a heurística recomendar.")

    ui_parser = subparsers.add_parser("ui", help="Abre a TUI opcional; o menu de texto é o modo principal.")
    ui_parser.add_argument("target", nargs="?", help="Pasta ou arquivo inicial opcional.")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Varre em etapas (Etapa 1: inventário no SO; Etapa 2: tabela fixa + scanner linha por linha; ESC para parar).",
    )
    scan_parser.add_argument(
        "targets",
        nargs="*",
        help="Pastas ou arquivos a examinar (se omitido, varre o SO do usuário).",
    )
    scan_parser.add_argument(
        "--full-system",
        action="store_true",
        help="Varre o sistema inteiro (todos os discos locais) em background (demora mais tempo).",
    )
    scan_parser.add_argument("--no-recursive", action="store_true", help="Não incluir subpastas.")
    scan_parser.add_argument(
        "--no-ignore-dirs",
        action="store_true",
        help="Não ignorar pastas padrão (.git, node_modules, .venv, __pycache__).",
    )
    scan_parser.add_argument(
        "--max-size-mb",
        type=float,
        default=0.0,
        help="Limite opcional em MB (padrão: 0 = SEM LIMITE, analisa o arquivo inteiro).",
    )
    scan_parser.add_argument(
        "--max-depth",
        type=int,
        default=25,
        help="Profundidade máxima de subpastas (padrão: 25).",
    )
    scan_parser.add_argument(
        "--loader-delay-ms",
        type=int,
        default=0,
        help="Compatibilidade (0 = velocidade máxima nativa).",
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
    scan_parser.add_argument("--json", help="Exporta relatório local em JSON.")
    scan_parser.add_argument("--csv", help="Exporta relatório local em CSV.")
    scan_parser.add_argument("--save-table", help="Salva a tabela consolidada de alertas em CSV.")
    scan_parser.add_argument("--no-freeze", action="store_true", help="Somente audita, sem mover arquivos suspeitos.")
    scan_parser.add_argument(
        "--fail-on-alerts",
        action="store_true",
        help="Retorna código de saída 1 caso algum arquivo apresente alertas.",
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

    blacklist_parser = subparsers.add_parser("blacklist", help="Administra e verifica links ou domínios bloqueados.")
    blacklist_sub = blacklist_parser.add_subparsers(dest="blacklist_action", required=True)
    blacklist_list = blacklist_sub.add_parser("list", help="Lista domínios e URLs cadastrados (50 por padrão).")
    blacklist_list.add_argument("--limit", type=int, default=50, help="Quantidade a mostrar (padrão: 50).")
    blacklist_list.add_argument("--all", action="store_true", help="Mostra todos os itens.")
    blacklist_sub.add_parser("add", help="Adiciona um domínio ou URL HTTP(S).").add_argument("indicator")
    blacklist_sub.add_parser("remove", help="Remove pelo ID, domínio ou URL.").add_argument("indicator")
    blacklist_sub.add_parser("check", help="Retorna código 1 se um arquivo/pasta contiver item da lista.").add_argument("path")
    blacklist_sub.add_parser("import", help="Importa links e domínios de CSV, JSON, MD, TXT ou YAML.").add_argument("file")

    freezer_parser = subparsers.add_parser("freezer", help="Lista ou restaura itens da Geladeira local.")
    freezer_sub = freezer_parser.add_subparsers(dest="freezer_action", required=True)
    freezer_sub.add_parser("list", help="Lista itens congelados.")
    thaw_parser = freezer_sub.add_parser("thaw", help="Restaura um item pelo ID, sem sobrescrever arquivos existentes.")
    thaw_parser.add_argument("id", help="ID FRZ-... exibido em freezer list.")
    thaw_parser.add_argument("--to", help="Destino alternativo para restauração.")

    rules_parser = subparsers.add_parser("rules", help="Administra listas de links e regras personalizadas.")
    rules_sub = rules_parser.add_subparsers(dest="rules_action", required=True)

    rules_sub.add_parser("list", help="Lista todas as regras nativas e personalizadas.")

    add_p = rules_sub.add_parser("add", help="Adiciona um domínio, URL ou regra personalizada.")
    add_p.add_argument("--id", required=True, help="Código único da regra (ex.: USR-001).")
    add_p.add_argument("--name", help="Nome descritivo da regra.")
    add_p.add_argument(
        "--type",
        choices=["domain", "url"],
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

    imp_p = rules_sub.add_parser(
        "import",
        help="Carrega indicadores de links/domínios suspeitos de CSV, MD, TXT, JSON ou YAML.",
    )
    imp_p.add_argument("file", help="Caminho do arquivo local (.csv, .md, .txt, .json, .yaml).")
    imp_p.add_argument("--source", help="Rótulo de origem dos links.")
    imp_p.add_argument("--overwrite", action="store_true", help="Confirma sobrescrita de IDs duplicados.")

    exp_p = rules_sub.add_parser("export", help="Exporta links e regras personalizadas para JSON, CSV, TXT ou MD.")
    exp_p.add_argument("file", help="Caminho do arquivo de destino.")
    exp_p.add_argument(
        "--format",
        choices=["json", "csv", "txt", "md"],
        default="json",
        help="Formato de exportação (json, csv, txt ou md).",
    )
    exp_p.add_argument("--overwrite", action="store_true", help="Confirma sobrescrita se o arquivo existir.")

    rules_sub.add_parser("plugins", help="Lista plugins Python presentes na pasta local (sem executá-los).")

    exceptions_parser = subparsers.add_parser("exceptions", help="Administra exceções exatas para alertas de links.")
    exceptions_sub = exceptions_parser.add_subparsers(dest="exceptions_action", required=True)
    exceptions_sub.add_parser("list", help="Lista domínios e URLs permitidos.")
    exception_add = exceptions_sub.add_parser("add", help="Adiciona exceção exata de domínio ou URL.")
    exception_add.add_argument("kind", choices=["domain", "url"])
    exception_add.add_argument("value")
    exception_add.add_argument("--reason", default="", help="Motivo documentado do falso positivo.")
    exception_remove = exceptions_sub.add_parser("remove", help="Remove uma exceção pelo ID.")
    exception_remove.add_argument("id")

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

    if args.command in (None, "menu"):
        if args.command is None and not sys.stdin.isatty():
            parser.print_help()
            return 0
        from suiteplay.menu import run_menu

        return run_menu(Path(args.data_dir) if args.data_dir else None,
                        Path(args.progress_log) if args.progress_log else None)

    if args.command == "ui":
        from suiteplay.tui import SuitePlayApp

        target = getattr(args, "target", None)
        data_dir = Path(args.data_dir) if args.data_dir else None
        app = SuitePlayApp(initial_target=target, data_dir=data_dir)
        app.run()
        return 0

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
                print("Instale a integração MCP com `pip install 'suite-play[mcp]'`.", file=sys.stderr)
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
            table = Table(title="Geladeira Suite Play")
            for name in ("ID", "Arquivo original", "SHA-256", "Congelado em"):
                table.add_column(name)
            for item in vault.load_entries(only_frozen=True):
                table.add_row(item.freeze_id, rich_escape(item.original_path), item.sha256, item.frozen_at)
            console.print(table)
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
