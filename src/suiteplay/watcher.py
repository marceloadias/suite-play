"""Local polling monitor for new or changed skill and text files."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Callable

from suiteplay.models import FileScanResult, ScanConfig
from suiteplay.rule_store import RuleStore
from suiteplay.scanner import SkillScanner


def default_watch_paths() -> list[Path]:
    home = Path.home()
    candidates = (
        home / "Downloads",
        home / ".agents" / "skills",
        home / ".codex" / "skills",
        home / ".claude" / "skills",
        home / ".cursor" / "skills",
        home / ".config" / "opencode" / "skills",
    )
    paths: list[Path] = []
    for candidate in candidates:
        try:
            if candidate.is_dir() and not candidate.is_symlink():
                paths.append(candidate.resolve())
        except OSError:
            continue
    return paths


class WatchManager:
    def __init__(self, store: RuleStore) -> None:
        self.store = store
        self.paths_file = store.data_dir / "watch_paths.json"
        self.pid_file = store.data_dir / "watch.pid.json"
        self.heartbeat_file = store.data_dir / "watch.heartbeat"
        self.stop_file = store.data_dir / "watch.stop"
        self.events_file = store.data_dir / "watch-events.jsonl"

    def _configured_paths(self) -> list[str]:
        try:
            raw = json.loads(self.paths_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        values = raw.get("paths") if isinstance(raw, dict) else None
        if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
            raise ValueError("Invalid watch_paths.json; the file was not changed.")
        return [str(Path(value).expanduser().resolve()) for value in values]

    def paths(self) -> list[Path]:
        try:
            configured = [Path(value) for value in self._configured_paths()]
        except (OSError, ValueError, TypeError):
            configured = []
        result: list[Path] = []
        for path in [*default_watch_paths(), *configured]:
            try:
                if path.is_dir() and not path.is_symlink():
                    resolved = path.resolve()
                    if resolved not in result:
                        result.append(resolved)
            except OSError:
                continue
        return result

    def add_path(self, raw_path: str) -> tuple[bool, str]:
        path = Path(raw_path).expanduser()
        if path.is_symlink() or not path.is_dir():
            return False, "Watch path must be an existing directory, not a symlink."
        resolved = path.resolve()
        if resolved == Path(resolved.anchor):
            return False, "A filesystem root is too broad for continuous monitoring."
        if resolved == self.store.data_dir.resolve() or self.store.data_dir.resolve() in resolved.parents:
            return False, "Suite Play's own data directory cannot be watched."
        try:
            configured = self._configured_paths()
        except (OSError, ValueError, TypeError) as exc:
            return False, str(exc)
        if str(resolved) not in configured:
            configured.append(str(resolved))
        try:
            self._save_paths(configured)
        except OSError as exc:
            return False, f"Could not save watch paths: {exc}"
        return True, f"Watching: {resolved}"

    def remove_path(self, raw_path: str) -> tuple[bool, str]:
        resolved = str(Path(raw_path).expanduser().resolve())
        try:
            configured = self._configured_paths()
        except (OSError, ValueError, TypeError) as exc:
            return False, str(exc)
        if resolved not in configured:
            return False, "Path is not in the custom watch list."
        configured.remove(resolved)
        try:
            self._save_paths(configured)
        except OSError as exc:
            return False, f"Could not save watch paths: {exc}"
        return True, f"Removed: {resolved}"

    def _save_paths(self, paths: list[str]) -> None:
        temporary = self.paths_file.with_suffix(".tmp")
        temporary.write_text(json.dumps({"paths": paths}, indent=2, ensure_ascii=False), encoding="utf-8")
        temporary.replace(self.paths_file)

    def event(self, name: str, **fields: object) -> None:
        with self.events_file.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"event": name, **fields}, ensure_ascii=False) + "\n")

    def _pid(self) -> int:
        try:
            return int(json.loads(self.pid_file.read_text(encoding="utf-8"))["pid"])
        except (OSError, ValueError, KeyError, TypeError):
            return 0

    def is_running(self) -> bool:
        try:
            return time.time() - self.heartbeat_file.stat().st_mtime < 15
        except OSError:
            return False

    def stop(self) -> tuple[bool, str]:
        if not self.is_running():
            return False, "Watcher is not running."
        self.stop_file.write_text("stop\n", encoding="ascii")
        return True, "Stop requested; watcher will exit after its current file."

    def run(self, interval: float = 5.0, freeze: bool = False,
            on_result: Callable[[FileScanResult], None] | None = None) -> int:
        if not self.store.is_full_os_baseline_completed()[0]:
            raise RuntimeError("Complete the full OS baseline before watching individual files.")
        if self.is_running():
            raise RuntimeError(f"Watcher is already running (PID {self._pid()}).")
        paths = self.paths()
        if not paths:
            raise RuntimeError("No directories to watch.")
        self.stop_file.unlink(missing_ok=True)
        scanner = SkillScanner(rule_store=self.store, config=ScanConfig(auto_freeze_suspicious=freeze))
        service = WatchService(scanner, paths)
        def rule_signature() -> tuple[tuple[int, int], ...]:
            values: list[tuple[int, int]] = []
            for path in (self.store.custom_rules_file, self.store.exceptions_file):
                try:
                    stat = path.stat()
                    values.append((stat.st_mtime_ns, stat.st_size))
                except OSError:
                    values.append((0, 0))
            return tuple(values)

        rules_at = rule_signature()
        pid = os.getpid()
        self.pid_file.write_text(json.dumps({"pid": pid}), encoding="utf-8")
        heartbeat_stop = threading.Event()
        cancel_event = threading.Event()

        def heartbeat() -> None:
            while not heartbeat_stop.is_set():
                self.heartbeat_file.write_text(str(time.time()), encoding="ascii")
                if self.stop_file.exists():
                    cancel_event.set()
                heartbeat_stop.wait(1)

        heartbeat_thread = threading.Thread(target=heartbeat, name="suiteplay-watch-heartbeat", daemon=True)
        heartbeat_thread.start()
        self.event("started", paths=[str(p) for p in paths], freeze=freeze)
        try:
            # Audit the current watch set once so files added after the baseline but
            # before the monitor started cannot be silently treated as old files.
            initial_scanner = SkillScanner(rule_store=self.store, config=ScanConfig(auto_freeze_suspicious=False))
            initial_paths = service.prime()
            initial_alerts: list[FileScanResult] = []
            initial_examined = 0
            last_notice = 0.0
            for path in initial_paths:
                if self.stop_file.exists():
                    break
                result = initial_scanner.scan_file(path, cancel_event=cancel_event)
                if not result.skipped and not result.error:
                    initial_examined += 1
                    if result.has_findings:
                        initial_alerts.append(result)
                now = time.monotonic()
                if now - last_notice >= 2:
                    self.event("initial_progress", examined=initial_examined, total=len(initial_paths))
                    last_notice = now
            self.event("initial_summary", examined=initial_examined, alerts=len(initial_alerts),
                       cancelled=self.stop_file.exists())
            for result in initial_alerts:
                self.event("found", path=result.file_path, status="ALERTA",
                           injection=result.injection_count, infection=result.infection_count)
                if on_result is not None:
                    on_result(result)
            while not self.stop_file.exists():
                time.sleep(max(0.2, interval))
                if self.stop_file.exists():
                    break
                updated_paths = self.paths()
                if updated_paths != service.paths:
                    service.paths = updated_paths
                    service.prime()
                current_rules = rule_signature()
                if current_rules != rules_at:
                    service.scanner = SkillScanner(rule_store=self.store, config=ScanConfig(auto_freeze_suspicious=freeze))
                    rules_at = current_rules
                    self.event("rules_reloaded")
                results = service.poll()
                if results:
                    self.event("count", examined=service.total_examined, alerts=service.total_alerted)
                for result in results:
                    if on_result is not None:
                        on_result(result)
                    if result.has_findings:
                        self.event("found", path=result.file_path,
                                   status="CONGELADO" if result.is_frozen else "ALERTA",
                                   injection=result.injection_count, infection=result.infection_count)
        except KeyboardInterrupt:
            pass
        finally:
            heartbeat_stop.set()
            heartbeat_thread.join(timeout=2)
            self.event("stopped")
            self.heartbeat_file.unlink(missing_ok=True)
            if self._pid() == pid:
                self.pid_file.unlink(missing_ok=True)
            self.stop_file.unlink(missing_ok=True)
        return 0


class WatchService:
    """Scan only stable files that appeared or changed after the initial snapshot."""

    def __init__(self, scanner: SkillScanner, paths: list[Path]) -> None:
        self.scanner = scanner
        self.paths = paths
        self._known: dict[Path, tuple[int, int]] = {}
        self._pending: dict[Path, tuple[int, int]] = {}
        self.total_examined = 0
        self.total_alerted = 0

    def _snapshot(self) -> dict[Path, tuple[int, int]]:
        current: dict[Path, tuple[int, int]] = {}
        data_dir = self.scanner.rule_store.data_dir.resolve() if self.scanner.rule_store else None
        for path, _, _ in self.scanner.iter_discover_files(self.paths):
            if data_dir is not None and (path == data_dir or data_dir in path.parents):
                continue
            try:
                stat = path.stat()
                current[path] = (stat.st_size, stat.st_mtime_ns)
            except OSError:
                continue
        return current

    def prime(self) -> list[Path]:
        self._known = self._snapshot()
        self._pending.clear()
        return list(self._known)

    def poll(self) -> list[FileScanResult]:
        current = self._snapshot()
        results: list[FileScanResult] = []
        for path, signature in current.items():
            previous = self._known.get(path)
            if previous != signature:
                self._pending[path] = signature
            elif self._pending.get(path) == signature:
                result = self.scanner.scan_file(path, base_dir=path.parent)
                try:
                    after = path.stat()
                    stable = (after.st_size, after.st_mtime_ns) == signature
                except OSError:
                    stable = False
                if (stable or result.is_frozen) and not result.skipped and not result.error:
                    results.append(result)
                    self.total_examined += 1
                    self.total_alerted += int(result.has_findings)
                    self._pending.pop(path, None)
        self._known = current
        self._pending = {p: sig for p, sig in self._pending.items() if p in current}
        return results
