"""Motor heurístico de varredura local do Suite Play (suiteplay.app).

Garantias rigorosas de segurança:
- 100% offline: não importa `urllib.request`, `http.client`, `requests`, `socket` nem segue URLs.
- Sem execução: jamais executa `subprocess`, `os.system`, `eval` ou `exec` sobre arquivos analisados.
- Tratamento resiliente de codificação de texto e detecção de arquivos binários.
- Limites configuráveis de tamanho de arquivo e profundidade de diretórios.
- Suporte a cancelamento cooperativo em tempo real e callback de progresso.
"""

from __future__ import annotations

import bisect
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from suiteplay.models import (
    Category,
    DEFAULT_SKILL_FILENAMES,
    FileScanResult,
    Finding,
    RuleDefinition,
    ScanConfig,
    ScanReport,
    Severity,
)
from suiteplay.rule_store import PLUGIN_CONSENT_TOKEN, RuleStore, compile_rule_pattern

ProgressCallback = Callable[[int, int, str], None]


def is_probably_binary(raw_bytes: bytes) -> bool:
    """Detecta arquivos binários procurando bytes nulos fora de padrões UTF-16/UTF-32 com BOM."""
    if not raw_bytes:
        return False
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return False
    sample = raw_bytes[:8192]
    if b"\x00" in sample:
        return True
    return False


def decode_text_safely(raw_bytes: bytes) -> Tuple[str, str, bool]:
    """Lê bytes como texto testando codificações comuns com fallback seguro sem falhar."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        try:
            return raw_bytes.decode("utf-8-sig"), "utf-8-sig", False
        except UnicodeDecodeError:
            pass

    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw_bytes.decode("utf-16"), "utf-16", False
        except UnicodeDecodeError:
            pass

    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return raw_bytes.decode(enc), enc, False
        except UnicodeDecodeError:
            continue

    return raw_bytes.decode("utf-8", errors="replace"), "utf-8 (replace)", True


def _build_line_offsets(text: str) -> List[int]:
    offsets = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            offsets.append(idx + 1)
    return offsets


def _offset_to_line_col(offsets: List[int], pos: int) -> Tuple[int, int]:
    line_idx = bisect.bisect_right(offsets, pos) - 1
    line_number = line_idx + 1
    col_number = (pos - offsets[line_idx]) + 1
    return line_number, col_number


def _extract_clean_snippet(lines: List[str], line_number: int, max_len: int = 180) -> str:
    if 1 <= line_number <= len(lines):
        raw_line = lines[line_number - 1].strip()
    else:
        raw_line = ""
    visible = (
        raw_line.replace("\u200b", "<ZWSP>")
        .replace("\u200c", "<ZWNJ>")
        .replace("\u200d", "<ZWJ>")
        .replace("\u202e", "<RLO>")
        .replace("\u202d", "<LRO>")
    )
    if len(visible) > max_len:
        return visible[: max_len - 3] + "..."
    return visible


class SkillScanner:
    """Scanner heurístico principal separado da camada de interface."""

    def __init__(
        self,
        rules: Optional[Sequence[RuleDefinition]] = None,
        rule_store: Optional[RuleStore] = None,
        config: Optional[ScanConfig] = None,
    ) -> None:
        self.config = config or ScanConfig()
        self.rule_store = rule_store
        if rules is not None:
            self.rules = [r for r in rules if r.enabled]
        elif rule_store is not None:
            self.rules = rule_store.get_all_rules(only_enabled=True)
        else:
            from suiteplay.builtin_rules import get_builtin_rules

            self.rules = [r for r in get_builtin_rules() if r.enabled]

        self._compiled_rules: List[Tuple[RuleDefinition, re.Pattern[str]]] = []
        for rule in self.rules:
            try:
                self._compiled_rules.append((rule, compile_rule_pattern(rule)))
            except (re.error, ValueError):
                continue

        self._plugins = []
        if (
            self.config.enable_python_plugins
            and self.config.plugin_confirmation_token == PLUGIN_CONSENT_TOKEN
            and self.rule_store is not None
        ):
            self._plugins = self.rule_store.load_verified_plugin_callables(
                self.config.plugin_confirmation_token
            )

    def _is_supported_file(self, path: Path) -> bool:
        if self.config.scan_all_text_files:
            return True
        name_lower = path.name.lower()
        if name_lower in DEFAULT_SKILL_FILENAMES:
            return True
        suffix_lower = path.suffix.lower()
        if suffix_lower in self.config.allowed_extensions:
            return True
        if name_lower in self.config.allowed_extensions:
            return True
        return False

    def discover_files(
        self,
        targets: Iterable[Path | str],
        cancel_event: Optional[threading.Event] = None,
    ) -> List[Tuple[Path, Path, Optional[str]]]:
        discovered: List[Tuple[Path, Path, Optional[str]]] = []
        seen: set[Path] = set()
        ignored_lower = (
            {d.lower() for d in self.config.ignored_dirs}
            if self.config.ignore_default_dirs
            else set()
        )

        for raw_target in targets:
            if cancel_event and cancel_event.is_set():
                break

            target_path = Path(str(raw_target).strip().strip('"').strip("'")).expanduser()
            if not target_path.exists():
                continue

            resolved_target = target_path.resolve()

            if resolved_target.is_file():
                if resolved_target not in seen:
                    seen.add(resolved_target)
                    discovered.append((resolved_target, resolved_target.parent, None))
                continue

            if resolved_target.is_dir():
                base_parts_len = len(resolved_target.parts)
                for root, dirs, files in os.walk(resolved_target, topdown=True, followlinks=False):
                    if cancel_event and cancel_event.is_set():
                        break

                    root_path = Path(root)
                    current_depth = len(root_path.parts) - base_parts_len

                    if ignored_lower:
                        dirs[:] = [d for d in dirs if d.lower() not in ignored_lower]

                    if not self.config.include_subfolders:
                        dirs[:] = []
                    elif current_depth >= self.config.max_depth:
                        dirs[:] = []

                    for fname in sorted(files):
                        fpath = (root_path / fname).resolve()
                        if fpath in seen:
                            continue
                        if not self._is_supported_file(fpath):
                            continue
                        seen.add(fpath)
                        discovered.append((fpath, resolved_target, None))

        return discovered

    def scan_file(self, file_path: Path, base_dir: Optional[Path] = None) -> FileScanResult:
        rel_path = str(file_path.name)
        if base_dir is not None:
            try:
                rel_path = str(file_path.relative_to(base_dir))
            except ValueError:
                rel_path = str(file_path)

        try:
            stat = file_path.stat()
            size_bytes = stat.st_size
        except OSError as exc:
            return FileScanResult(
                file_path=str(file_path),
                relative_path=rel_path,
                size_bytes=0,
                error=f"Não foi possível acessar metadados do arquivo: {exc}",
            )

        if size_bytes > self.config.max_file_size_bytes:
            max_mb = self.config.max_file_size_bytes / (1024 * 1024)
            return FileScanResult(
                file_path=str(file_path),
                relative_path=rel_path,
                size_bytes=size_bytes,
                skipped=True,
                skip_reason=f"Arquivo excede o limite configurado ({size_bytes} bytes > {max_mb:.2f} MB).",
            )

        try:
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            return FileScanResult(
                file_path=str(file_path),
                relative_path=rel_path,
                size_bytes=size_bytes,
                error=f"Erro de leitura do arquivo: {exc}",
            )

        if is_probably_binary(raw_bytes):
            return FileScanResult(
                file_path=str(file_path),
                relative_path=rel_path,
                size_bytes=size_bytes,
                skipped=True,
                skip_reason="Arquivo identificado como binário (ignorado por segurança).",
            )

        text, encoding_used, had_warnings = decode_text_safely(raw_bytes)
        result = FileScanResult(
            file_path=str(file_path),
            relative_path=rel_path,
            size_bytes=size_bytes,
            encoding_used=encoding_used,
            had_decoding_warnings=had_warnings,
        )

        if not text:
            return result

        line_offsets = _build_line_offsets(text)
        lines = text.splitlines()
        ext_lower = file_path.suffix.lower()

        seen_keys: set[Tuple[str, int, str]] = set()

        for rule, regex in self._compiled_rules:
            if rule.file_extensions:
                allowed_rule_exts = {e.lower() for e in rule.file_extensions}
                if ext_lower not in allowed_rule_exts:
                    continue

            for match in regex.finditer(text):
                start_pos = match.start()
                line_num, col_num = _offset_to_line_col(line_offsets, start_pos)
                matched_str = match.group(0)
                matched_preview = matched_str[:120] + ("..." if len(matched_str) > 120 else "")
                dedup_key = (rule.id, line_num, matched_preview)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                snippet = _extract_clean_snippet(lines, line_num)
                result.findings.append(
                    Finding(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        category=rule.category,
                        description=rule.description,
                        guidance=rule.guidance,
                        file_path=str(file_path),
                        line_number=line_num,
                        column_number=col_num,
                        snippet=snippet,
                        matched_text=matched_preview,
                        source=rule.source,
                    )
                )

        for plugin_name, plugin_fn in self._plugins:
            try:
                plugin_findings = plugin_fn(str(file_path), text) or []
                for item in plugin_findings:
                    if not isinstance(item, dict):
                        continue
                    sev_raw = str(item.get("severity", "low")).lower()
                    sev = Severity(sev_raw) if sev_raw in {s.value for s in Severity} else Severity.LOW
                    line_no = item.get("line_number")
                    snippet = str(
                        item.get("snippet")
                        or (_extract_clean_snippet(lines, int(line_no)) if isinstance(line_no, int) else "")
                    )
                    result.findings.append(
                        Finding(
                            rule_id=str(item.get("rule_id", f"PLG-{plugin_name}")),
                            rule_name=str(item.get("rule_name", f"Plugin {plugin_name}")),
                            severity=sev,
                            category=Category.PLUGIN,
                            description=str(item.get("description", "Indício reportado por plugin local.")),
                            guidance=str(
                                item.get("guidance", "Revise o trecho reportado pelo plugin local.")
                            ),
                            file_path=str(file_path),
                            line_number=int(line_no) if isinstance(line_no, int) else None,
                            column_number=None,
                            snippet=snippet[:180],
                            matched_text=str(item.get("matched_text", ""))[:120],
                            source=f"Plugin local: {plugin_name}",
                        )
                    )
            except Exception as exc:
                result.findings.append(
                    Finding(
                        rule_id="SP-PLG-ERR",
                        rule_name=f"Falha ao executar plugin {plugin_name}",
                        severity=Severity.INFO,
                        category=Category.PLUGIN,
                        description=f"O plugin local '{plugin_name}' lançou uma exceção: {exc}",
                        guidance="Revise o código do plugin local na pasta de dados do Suite Play.",
                        file_path=str(file_path),
                        line_number=None,
                        column_number=None,
                        snippet="",
                        matched_text="",
                        source=f"Plugin local: {plugin_name}",
                    )
                )

        result.findings.sort(
            key=lambda f: (-f.severity.rank, f.line_number if f.line_number is not None else 0)
        )
        return result

    def scan_targets(
        self,
        targets: Sequence[Path | str],
        progress_callback: Optional[ProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> ScanReport:
        started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        target_strs = [str(t) for t in targets]

        discovered = self.discover_files(targets, cancel_event=cancel_event)
        total = len(discovered)
        results: List[FileScanResult] = []
        cancelled = False

        for idx, (fpath, base_dir, _) in enumerate(discovered, start=1):
            if cancel_event and cancel_event.is_set():
                cancelled = True
                break

            if progress_callback:
                progress_callback(idx, total, str(fpath))

            file_result = self.scan_file(fpath, base_dir=base_dir)
            results.append(file_result)

        finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return ScanReport(
            started_at=started_at,
            finished_at=finished_at,
            targets=target_strs,
            cancelled=cancelled,
            files=results,
        )
