"""Menu principal de texto do Suite Play, sem interface de botões."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import sys

from rich.markup import escape as rich_escape

from suiteplay.models import ScanReport
from suiteplay.reporter import export_infected_summary_table
from suiteplay.rule_store import RuleStore


def run_menu(data_dir: Path | None = None, progress_log: Path | None = None) -> int:
    # A importação tardia mantém os comandos diretos da CLI independentes do menu.
    from suiteplay.cli import build_parser, cmd_scan, console, main

    prefix = ["--data-dir", str(data_dir)] if data_dir is not None else []
    if progress_log is not None:
        prefix.extend(["--progress-log", str(progress_log)])
    store = RuleStore(data_dir=data_dir)
    parser = build_parser()
    last_report: ScanReport | None = None

    def ask(prompt: str) -> str:
        if sys.stdout.isatty():
            return input(prompt)
        # Em pipes, uma linha completa permite acompanhar o menu via Tee-Object.
        console.print(prompt, markup=False)
        return input()

    def yes(prompt: str) -> bool:
        return ask(prompt).strip().lower() in {"y", "yes", "s", "sim"}

    def save_report(report: ScanReport) -> None:
        formats = {"1": "csv", "2": "json", "3": "md", "4": "txt"}
        choice = ask("Formato: 1 CSV | 2 JSON | 3 Markdown | 4 TXT [1]: ").strip() or "1"
        suffix = formats.get(choice)
        if suffix is None:
            console.print("Formato inválido; nenhum arquivo foi criado.")
            return
        default_name = f"tabela_suiteplay_{datetime.now():%Y%m%d_%H%M%S}.{suffix}"
        raw = ask(f"Onde salvar? [./{default_name}]: ").strip().strip('"')
        destination = Path(raw or default_name).expanduser()
        if destination.suffix.lower() != f".{suffix}":
            console.print(f"Use um caminho terminado em .{suffix}.")
            return
        overwrite = destination.exists() and yes(f"O arquivo {destination} já existe. Sobrescrever? [y/N] ")
        ok, message = export_infected_summary_table(report, destination, overwrite=overwrite)
        console.print(rich_escape(message))
        if ok:
            console.print(f"Caminho salvo: {rich_escape(str(destination.resolve()))}")

    def scan() -> ScanReport | None:
        done, _ = store.is_full_os_baseline_completed()
        console.print("1. Varredura completa do SO\n2. Arquivo ou pasta")
        scope = ask("Escolha [1/2]: ").strip()
        if scope not in {"1", "2"}:
            console.print("Escolha 1 ou 2.")
            return None
        if scope == "2" and not done:
            console.print("Verificação individual bloqueada. Conclua primeiro a varredura completa do SO.")
            return None
        if scope == "1":
            targets = ["--full-system"]
            console.print("A varredura completa examina os arquivos elegíveis dos discos locais e pode demorar.")
        else:
            target = ask("Caminho do arquivo ou pasta: ").strip().strip('"')
            if not target:
                console.print("Informe um caminho.")
                return None
            targets = [target]
        if not yes("Iniciar varredura? [y/N] "):
            return None
        freeze = yes("Congelar automaticamente arquivos suspeitos? [y/N] ")
        argv = prefix + ["scan", *targets]
        if not freeze:
            argv.append("--no-freeze")
        captured: list[ScanReport] = []
        cmd_scan(parser.parse_args(argv), report_callback=captured.append, prompt_save_table=False)
        if not captured:
            return None
        report = captured[0]
        if yes("Salvar a tabela consolidada agora? [y/N] "):
            save_report(report)
        return report

    def rules() -> None:
        console.print(
            "1. Listar regras\n2. Importar lista de bloqueio\n3. Adicionar domínio ou URL suspeita\n"
            "4. Listar exceções\n5. Permitir domínio ou URL\n6. Remover exceção\n0. Voltar"
        )
        choice = ask("Escolha: ").strip()
        if choice == "1":
            main(prefix + ["rules", "list"])
        elif choice == "2":
            source = ask("Caminho da lista CSV, JSON, MD, TXT ou YAML: ").strip().strip('"')
            if source:
                main(prefix + ["rules", "import", source])
        elif choice == "3":
            indicator = ask("Domain or URL: ").strip()
            if indicator:
                main(prefix + ["blacklist", "add", indicator])
        elif choice == "4":
            main(prefix + ["exceptions", "list"])
        elif choice == "5":
            kind = ask("Escopo exato: 1 domínio | 2 URL: ").strip()
            if kind in {"1", "2"}:
                value = ask("Domínio ou URL: ").strip()
                reason = ask("Motivo da exceção: ").strip()
                if value and yes("Adicionar esta exceção? [y/N] "):
                    main(prefix + ["exceptions", "add", "domain" if kind == "1" else "url", value, "--reason", reason])
        elif choice == "6":
            exception_id = ask("ID da exceção: ").strip()
            if exception_id and yes(f"Remover {exception_id}? [y/N] "):
                main(prefix + ["exceptions", "remove", exception_id])

    def freezer() -> None:
        console.print("1. Listar itens congelados\n2. Descongelar por ID\n0. Voltar")
        choice = ask("Escolha: ").strip()
        if choice == "1":
            main(prefix + ["freezer", "list"])
        elif choice == "2":
            freeze_id = ask("ID do item: ").strip()
            if freeze_id and yes(f"Restaurar {freeze_id} ao caminho original? [y/N] "):
                main(prefix + ["freezer", "thaw", freeze_id])

    def blacklist() -> None:
        console.print("1. List\n2. Add domain or URL\n3. Remove\n4. Check file or directory\n"
                      "5. Import link list\n0. Back")
        choice = ask("Choose: ").strip()
        if choice == "1":
            main(prefix + ["blacklist", "list"])
        elif choice in {"2", "3"}:
            indicator = ask("Domain, URL or ID: ").strip()
            if indicator:
                main(prefix + ["blacklist", "add" if choice == "2" else "remove", indicator])
        elif choice == "4":
            path = ask("File or directory: ").strip().strip('"')
            if path:
                main(prefix + ["blacklist", "check", path])
        elif choice == "5":
            path = ask("CSV, JSON, MD, TXT or YAML file: ").strip().strip('"')
            if path:
                main(prefix + ["blacklist", "import", path])

    def watch() -> None:
        console.print("1. Status\n2. Run watcher in this terminal (audit only)\n3. Stop watcher\n"
                      "4. List directories\n5. Add directory\n6. Remove directory\n0. Back")
        choice = ask("Choose: ").strip()
        actions = {"1": "status", "2": "run", "3": "stop", "4": "list"}
        if choice in actions:
            main(prefix + ["watch", actions[choice]])
        elif choice in {"5", "6"}:
            path = ask("Directory path: ").strip().strip('"')
            if path:
                main(prefix + ["watch", "add" if choice == "5" else "remove", path])

    def help_text() -> None:
        console.print("/scan       Varrer o SO ou, após o baseline, um arquivo/pasta")
        console.print("/rules      Administrar lista de bloqueio e exceções; visualizar regras nativas")
        console.print("/blacklist  Adicionar, listar ou remover domínios e URLs suspeitos")
        console.print("/freezer    Listar ou restaurar itens congelados")
        console.print("/report     Salvar a tabela da última varredura")
        console.print("/watch      Configurar monitoramento automático")
        console.print("/help       Mostrar estes comandos")
        console.print("/cls        Limpar a tela do terminal")
        console.print("/exit       Encerrar")
        console.print("Aliases anteriores: /regras, /geladeira, /relatorio, /ajuda, /sair")
        console.print("Comandos diretos: suiteplay scan --full-system | suiteplay freezer list")

    console.print("Suite Play — menu de texto")
    done, when = store.is_full_os_baseline_completed()
    console.print(
        f"Baseline concluído em {rich_escape(when)}; varreduras individuais liberadas."
        if done else "Baseline pendente. Execute /scan → 1 para habilitar varreduras individuais."
    )
    help_text()
    while True:
        try:
            command = ask("suiteplay> ").strip().lower()
            if command in {"/exit", "/sair", "sair", "exit", "quit"}:
                console.print("Até logo.")
                return 0
            if command in {"/help", "/ajuda", "ajuda", "help", "?"}:
                help_text()
            elif command in {"/cls", "cls", "/clear", "clear"}:
                if sys.stdout.isatty():
                    console.clear()
            elif command in {"/scan", "scan"}:
                report = scan()
                if report is not None:
                    last_report = report
            elif command in {"/rules", "/regras", "rules", "regras"}:
                rules()
            elif command in {"/blacklist", "blacklist"}:
                blacklist()
            elif command in {"/freezer", "/geladeira", "freezer", "geladeira"}:
                freezer()
            elif command in {"/watch", "watch"}:
                watch()
            elif command in {"/report", "/relatorio", "report", "relatorio"}:
                if last_report is None:
                    console.print("Nenhuma varredura concluída nesta sessão.")
                else:
                    save_report(last_report)
            elif command:
                console.print("Comando desconhecido. Digite /help.")
        except (EOFError, KeyboardInterrupt):
            console.print("\nAté logo.")
            return 0
