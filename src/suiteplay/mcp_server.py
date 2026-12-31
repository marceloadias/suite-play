"""Servidor MCP local do Suite Play: auditoria por stdio, sem mover arquivos.

O módulo não inicia serviços nem produz saída no stdout ao ser importado.
As ferramentas de varredura usam o mesmo RuleStore e SkillScanner da CLI/TUI.
"""

from __future__ import annotations

import threading
import uuid
import json
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from suiteplay import __version__
from suiteplay.freezer import FreezerVault
from suiteplay.models import ScanConfig, ScanReport
from suiteplay.paths import get_system_scan_roots
from suiteplay.rule_store import RuleStore
from suiteplay.scanner import SkillScanner
from suiteplay.watcher import WatchManager


@dataclass
class _ScanJob:
    scan_id: str
    full_system: bool
    targets: list[Path]
    scan_prompt_injection: bool = True
    state: str = "running"
    discovered: int = 0
    processed: int = 0
    error: str = ""
    report: Optional[ScanReport] = None
    cancel_event: threading.Event = field(default_factory=threading.Event)


class McpScanService:
    """Sessões MCP de varredura sem congelamento e com uma tarefa ativa por processo."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.store = RuleStore(data_dir=data_dir)
        self.freezer = FreezerVault(data_dir=self.store.data_dir)
        self.watcher = WatchManager(self.store)
        self._lock = threading.RLock()
        self._jobs: dict[str, _ScanJob] = {}
        self._active_id: Optional[str] = None

    def status(self) -> dict[str, Any]:
        completed, completed_at = self.store.is_full_os_baseline_completed()
        return {
            "full_os_baseline_completed": completed,
            "full_os_baseline_completed_at": completed_at,
            "active_scan_id": self._active_id,
            "frozen_items_count": len(self.freezer.load_entries(only_frozen=True)),
            "scan_policy": "Audit only: MCP does not freeze or restore files.",
        }

    def watch_status(self) -> dict[str, Any]:
        return {
            "running": self.watcher.is_running(),
            "watched_paths": [str(path) for path in self.watcher.paths()],
            "events_file": str(self.watcher.events_file),
        }

    def watch_alerts(self, limit: int = 20) -> dict[str, Any]:
        if not 1 <= limit <= 50:
            return {"ok": False, "error": "Use limit between 1 and 50."}
        items: deque[dict[str, Any]] = deque(maxlen=limit)
        try:
            with self.watcher.events_file.open(encoding="utf-8") as stream:
                for line in stream:
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(event, dict) and event.get("event") == "found":
                        item = {key: event.get(key) for key in
                                ("path", "status", "injection", "infection")}
                        item["status"] = {"ALERTA": "ALERT", "CONGELADO": "FROZEN"}.get(
                            item["status"], item["status"]
                        )
                        items.append(item)
        except FileNotFoundError:
            pass
        return {"ok": True, "items": list(items)}

    def start_full_system_scan(self, scan_prompt_injection: bool = True) -> dict[str, Any]:
        """Inicia uma varredura dos arquivos elegíveis nas raízes detectadas do SO."""
        return self._start(get_system_scan_roots(), full_system=True, scan_prompt_injection=scan_prompt_injection)

    def start_target_scan(self, path: str, scan_prompt_injection: bool = True) -> dict[str, Any]:
        """Inicia varredura de arquivo/pasta após o baseline do SO."""
        if not self.store.is_full_os_baseline_completed()[0]:
            return {"ok": False, "error": "Complete suiteplay_start_full_system_scan first."}
        if not path or not path.strip():
            return {"ok": False, "error": "Enter a file or directory path."}
        target = Path(path).expanduser()
        if target.is_symlink() or not target.exists():
            return {"ok": False, "error": "Path not found or symbolic link not allowed."}
        return self._start([target.resolve()], full_system=False, scan_prompt_injection=scan_prompt_injection)

    def _start(self, targets: list[Path], full_system: bool, scan_prompt_injection: bool = True) -> dict[str, Any]:
        if not targets:
            return {"ok": False, "error": "No accessible scan root found."}
        with self._lock:
            if self._active_id is not None:
                return {"ok": False, "error": "A scan is already running.", "scan_id": self._active_id}
            scan_id = uuid.uuid4().hex
            job = _ScanJob(scan_id=scan_id, full_system=full_system, targets=targets,
                           scan_prompt_injection=scan_prompt_injection)
            self._jobs[scan_id] = job
            self._active_id = scan_id
            # Guarda apenas as três sessões mais recentes para limitar a RAM.
            for old_id in list(self._jobs)[:-3]:
                if old_id != scan_id:
                    del self._jobs[old_id]
            thread = threading.Thread(target=self._run, args=(job,), name="suiteplay-mcp-scan", daemon=True)
            thread.start()
        return {"ok": True, "scan_id": scan_id, "state": "running", "full_system": full_system}

    def _run(self, job: _ScanJob) -> None:
        try:
            scanner = SkillScanner(
                rule_store=self.store,
                config=ScanConfig(full_system_mode=job.full_system, auto_freeze_suspicious=False,
                                  scan_prompt_injection=job.scan_prompt_injection),
            )

            def on_discovery(count: int, _stats: object, _path: str) -> None:
                with self._lock:
                    job.discovered = count

            def on_result(_result: object) -> None:
                with self._lock:
                    job.processed += 1

            report = scanner.scan_targets(
                job.targets,
                cancel_event=job.cancel_event,
                discovery_callback=on_discovery,
                live_result_callback=on_result,
            )
            if job.full_system and not report.cancelled and report.total_examined_count > 0:
                self.store.mark_full_os_baseline_completed()
            with self._lock:
                job.report = report
                job.state = "cancelled" if report.cancelled else "completed"
        except Exception as exc:
            with self._lock:
                job.error = f"{type(exc).__name__}: {exc}"
                job.state = "error"
        finally:
            with self._lock:
                if self._active_id == job.scan_id:
                    self._active_id = None

    def scan_status(self, scan_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return {"ok": False, "error": "Session not found."}
            result: dict[str, Any] = {
                "ok": True,
                "scan_id": scan_id,
                "state": job.state,
                "full_system": job.full_system,
                "discovered": job.discovered,
                "processed": job.processed,
            }
            if job.error:
                result["error"] = job.error
            if job.report is not None:
                result["summary"] = job.report.summary_dict()
                result["cancelled"] = job.report.cancelled
            return result

    def cancel_scan(self, scan_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None or job.state != "running":
                return {"ok": False, "error": "Session not found or already closed."}
            job.cancel_event.set()
            return {"ok": True, "scan_id": scan_id, "state": "cancelling"}

    def scan_alerts(self, scan_id: str, offset: int = 0, limit: int = 20) -> dict[str, Any]:
        if offset < 0 or not 1 <= limit <= 50:
            return {"ok": False, "error": "Use offset >= 0 and limit between 1 and 50."}
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None or job.report is None:
                return {"ok": False, "error": "Report not yet available or session not found."}
            alerted = job.report.files_with_alerts
            items = []
            for item in alerted[offset : offset + limit]:
                items.append({
                    "original_path": item.file_path,
                    "status": "FROZEN" if item.is_frozen else "ALERT",
                    "injection_count": item.injection_count,
                    "infection_count": item.infection_count,
                    "highest_severity": item.highest_severity.value if item.highest_severity else "",
                    "rules": sorted({finding.rule_id for finding in item.findings}),
                    "findings": [
                        {
                            "rule_id": finding.rule_id,
                            "severity": finding.severity.value,
                            "category": finding.category.value,
                            "line_number": finding.line_number,
                        }
                        for finding in item.findings[:30]
                    ],
                    "findings_truncated": len(item.findings) > 30,
                })
            return {"ok": True, "total": len(alerted), "offset": offset, "items": items}

    def frozen_items(self, offset: int = 0, limit: int = 20) -> dict[str, Any]:
        if offset < 0 or not 1 <= limit <= 50:
            return {"ok": False, "error": "Use offset >= 0 and limit between 1 and 50."}
        entries = self.freezer.load_entries(only_frozen=True)
        return {
            "ok": True,
            "total": len(entries),
            "offset": offset,
            "items": [dict(entry.to_dict(), status="FROZEN") for entry in entries[offset : offset + limit]],
        }


def create_mcp_server(data_dir: Optional[Path] = None):
    """Cria servidor compatível com clientes MCP; só o comando CLI inicia stdio."""
    from mcp.server.mcpserver import MCPServer

    service = McpScanService(data_dir=data_dir)
    server = MCPServer(
        "suiteplay",
        version=__version__,
        instructions="Local heuristic scanner. Findings are indicators; review them before taking action.",
    )

    @server.tool()
    def suiteplay_status() -> dict[str, Any]:
        """Get the system baseline, active scan, and freezer item count."""
        return service.status()

    @server.tool()
    def suiteplay_watch_status() -> dict[str, Any]:
        """Check the local new-file watcher without changing settings."""
        return service.watch_status()

    @server.tool()
    def suiteplay_watch_alerts(limit: int = 20) -> dict[str, Any]:
        """List recent watcher alerts without file contents."""
        return service.watch_alerts(limit)

    @server.tool()
    def suiteplay_start_full_system_scan(scan_prompt_injection: bool = True) -> dict[str, Any]:
        """Start a background system audit without moving files. Poll the scan ID for progress."""
        return service.start_full_system_scan(scan_prompt_injection=scan_prompt_injection)

    @server.tool()
    def suiteplay_start_target_scan(path: str, scan_prompt_injection: bool = True) -> dict[str, Any]:
        """Audit a file or folder after the baseline without moving files."""
        return service.start_target_scan(path, scan_prompt_injection=scan_prompt_injection)

    @server.tool()
    def suiteplay_scan_status(scan_id: str) -> dict[str, Any]:
        """Get scan progress and summary for a session."""
        return service.scan_status(scan_id)

    @server.tool()
    def suiteplay_cancel_scan(scan_id: str) -> dict[str, Any]:
        """Solicita cancelamento de uma varredura iniciada por este servidor MCP."""
        return service.cancel_scan(scan_id)

    @server.tool()
    def suiteplay_scan_alerts(scan_id: str, offset: int = 0, limit: int = 20) -> dict[str, Any]:
        """List suspicious findings with pagination and limited snippets."""
        return service.scan_alerts(scan_id, offset=offset, limit=limit)

    @server.tool()
    def suiteplay_frozen_items(offset: int = 0, limit: int = 20) -> dict[str, Any]:
        """List frozen items without restoring or modifying files."""
        return service.frozen_items(offset=offset, limit=limit)

    return server
