"""Text command menu for the Suite Play scanner."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import sys

from rich.markup import escape as rich_escape

from suiteplay import __sponsor_url__
from suiteplay.models import ScanReport
from suiteplay.paths import resolve_downloads_file
from suiteplay.reporter import export_infected_summary_table
from suiteplay.rule_store import RuleStore


def run_menu(data_dir: Path | None = None, progress_log: Path | None = None) -> int:
    # A importação tardia mantém os comandos diretos da CLI independentes do menu.
    from suiteplay.cli import build_parser, choose_and_thaw, cmd_scan, console, get_system_scan_roots, main
    from suiteplay.freezer import FreezerVault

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
        choice = ask("Format: 1 CSV | 2 JSON | 3 Markdown | 4 TXT [1]: ").strip() or "1"
        suffix = formats.get(choice)
        if suffix is None:
            console.print("Invalid format; no file was created.")
            return
        default_name = f"suiteplay_table_{datetime.now():%Y%m%d_%H%M%S}.{suffix}"
        default_path = resolve_downloads_file("", default_name)
        raw = ask(f"Save to [{default_path}]: ").strip().strip('"')
        destination = resolve_downloads_file(raw, default_name)
        if destination.suffix.lower() != f".{suffix}":
            console.print(f"Use a path ending in .{suffix}.")
            return
        overwrite = destination.exists() and yes(f"{destination} already exists. Overwrite? [y/N] ")
        ok, message = export_infected_summary_table(report, destination, overwrite=overwrite)
        console.print(rich_escape(message))
        if ok:
            console.print(f"Saved to: {rich_escape(str(destination.resolve()))}")

    def scan() -> ScanReport | None:
        done, _ = store.is_full_os_baseline_completed()
        console.print("1. Full system scan\n2. File or directory")
        scope = ask("Choose [1/2]: ").strip()
        if scope not in {"1", "2"}:
            console.print("Choose 1 or 2.")
            return None
        if scope == "2" and not done:
            console.print("Individual scans are locked. Complete a full system scan first.")
            return None
        if scope == "1":
            targets = ["--full-system"]
            devices = get_system_scan_roots()
            console.print("Mounted devices:")
            for number, device in enumerate(devices, 1):
                console.print(f"{number}. {rich_escape(str(device))}")
            if len(devices) > 1:
                selected = ask("Devices to scan [all] or numbers separated by commas: ").strip().lower()
                if selected not in {"", "all", "a"}:
                    try:
                        indexes = [int(value.strip()) for value in selected.split(",")]
                    except ValueError:
                        console.print("Enter all or device numbers from the list.")
                        return None
                    if not indexes or any(index < 1 or index > len(devices) for index in indexes):
                        console.print("Enter all or device numbers from the list.")
                        return None
                    for index in dict.fromkeys(indexes):
                        targets.extend(["--device", str(devices[index - 1])])
            console.print("Devices are scanned one at a time. A partial selection does not complete the OS baseline.")
        else:
            target = ask("File or directory path: ").strip().strip('"')
            if not target:
                console.print("Enter a path.")
                return None
            targets = [target]
        console.print("Prompt injection analysis: 1. Scan (default)\n2. Skip")
        injection_choice = ask("Choose [1/2]: ").strip() or "1"
        if injection_choice not in {"1", "2"}:
            console.print("Choose 1 or 2.")
            return None
        if not yes("Start scan? [y/N] "):
            return None
        freeze = ask("Automatically freeze suspicious files? [Y/n] ").strip().lower() not in {
            "n", "no", "não", "nao",
        }
        argv = prefix + ["scan", *targets]
        if not freeze:
            argv.append("--no-freeze")
        if injection_choice == "2":
            argv.append("--no-prompt-injection")
        captured: list[ScanReport] = []
        cmd_scan(parser.parse_args(argv), report_callback=captured.append, prompt_save_table=False)
        if not captured:
            return None
        report = captured[0]
        if yes("Save the short findings list now? [y/N] "):
            save_report(report)
        return report

    def rules() -> None:
        console.print(
            "1. List rules\n2. Import blacklist\n3. Add suspicious domain or URL\n"
            "4. List exceptions\n5. Allow domain or URL\n6. Remove exception\n0. Back"
        )
        choice = ask("Choose: ").strip()
        if choice == "1":
            main(prefix + ["rules", "list"])
        elif choice == "2":
            source = ask("CSV, JSON, MD, TXT, or YAML list path: ").strip().strip('"')
            if source:
                main(prefix + ["rules", "import", source])
        elif choice == "3":
            indicator = ask("Domain or URL: ").strip()
            if indicator:
                main(prefix + ["blacklist", "add", indicator])
        elif choice == "4":
            main(prefix + ["exceptions", "list"])
        elif choice == "5":
            kind = ask("Exact scope: 1 domain | 2 URL: ").strip()
            if kind in {"1", "2"}:
                value = ask("Domain or URL: ").strip()
                reason = ask("Reason for exception: ").strip()
                if value and yes("Add this exception? [y/N] "):
                    main(prefix + ["exceptions", "add", "domain" if kind == "1" else "url", value, "--reason", reason])
        elif choice == "6":
            exception_id = ask("Exception ID: ").strip()
            if exception_id and yes(f"Remove {exception_id}? [y/N] "):
                main(prefix + ["exceptions", "remove", exception_id])

    def freezer() -> None:
        console.print("1. List frozen items\n2. Restore by number\n3. Restore by ID\n0. Back")
        choice = ask("Choose: ").strip()
        if choice == "1":
            main(prefix + ["freezer", "list"])
        elif choice == "2":
            choose_and_thaw(FreezerVault(data_dir=data_dir), ask, yes)
        elif choice == "3":
            freeze_id = ask("Item ID: ").strip()
            if freeze_id and yes(f"Restore {freeze_id} to its original path? [y/N] "):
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
        console.print("/scan       Scan the system or, after the baseline, a file or directory")
        console.print("/rules      Manage rules and link exceptions")
        console.print("/blacklist  Manage suspicious domains and URLs")
        console.print("/freezer    List or restore frozen items")
        console.print("/report     Save file paths and line numbers from the latest scan")
        console.print("/watch      Configure continuous monitoring")
        console.print("/update     Check GitHub Releases for a newer version")
        console.print("/sponsor    Show the GitHub Sponsors link")
        console.print("/help       Show these commands")
        console.print("/cls        Clear the terminal")
        console.print("/exit       Exit silently")
        console.print("Direct commands: suiteplay scan --full-system | suiteplay freezer list")

    console.print("Suite Play Scanner — command menu")
    done, when = store.is_full_os_baseline_completed()
    console.print(
        f"Baseline completed at {rich_escape(when)}; individual scans are available."
        if done else "Baseline pending. Run /scan → 1 before scanning individual files."
    )
    help_text()
    while True:
        try:
            command = ask("suiteplay> ").strip().lower()
            if command in {"/exit", "/sair", "sair", "exit", "quit"}:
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
            elif command in {"/update", "update"}:
                main(prefix + ["update", "check"])
            elif command in {"/sponsor", "sponsor"}:
                console.print(f"GitHub Sponsors: {__sponsor_url__}")
            elif command in {"/report", "/relatorio", "report", "relatorio"}:
                if last_report is None:
                    console.print("No scan has completed in this session.")
                else:
                    save_report(last_report)
            elif command:
                console.print("Unknown command. Type /help.")
        except (EOFError, KeyboardInterrupt):
            return 0
