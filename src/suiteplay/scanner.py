"""Motor heurístico de varredura local em streaming integral do Suite Play (suiteplay.app).

Diferencial sobre análises por IA:
- Lê 100% de todas as linhas de cada arquivo (.MD, skills e códigos de IA), do primeiro ao
  último byte, independente do tamanho do arquivo (streaming em memória constante).
- Emite progresso percentual real dentro de cada arquivo (0% -> 100%) com contadores
  ao vivo de `(X injection Y infection)`.
- 100% offline e zero execução de código analisado.
"""

from __future__ import annotations

import bisect
import collections
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Deque, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from suiteplay.freezer import FreezerVault
from suiteplay.models import (
    Category,
    DEFAULT_SKILL_FILENAMES,
    FileScanResult,
    Finding,
    GroupStats,
    RuleDefinition,
    ScanConfig,
    ScanReport,
    Severity,
    SYSTEM_PROTECTED_OR_VIRTUAL_DIRS,
    classify_file_group,
    create_empty_group_stats,
)
from suiteplay.rule_store import PLUGIN_CONSENT_TOKEN, RuleStore, compile_rule_pattern, link_matches_exception

ProgressCallback = Callable[[int, int, str], None]
# (file_path, percent_0_to_100, injection_count, infection_count)
FileProgressCallback = Callable[[str, int, int, int], None]
LiveResultCallback = Callable[[FileScanResult], None]
# (total_discovered_so_far, group_stats_dict, latest_file_path)
DiscoveryCallback = Callable[[int, Dict[str, GroupStats], str], None]


def format_audit_progress_line(
    filename: str,
    percent: int,
    injections: int,
    infections: int,
    bar_width: int = 22,
    name_width: int = 24,
) -> str:
    """Formata 1 linha limpa de progresso por arquivo:
    nome_arquivo ... |||||||||||||||||||||||||||||...  90% (0 injection 0 infection)
    """
    pct = max(0, min(100, int(percent)))
    filled = int(round((pct / 100.0) * bar_width))
    bar = ("|" * filled) + ("." * (bar_width - filled))

    clean_name = filename.strip()
    if len(clean_name) > name_width:
        clean_name = "..." + clean_name[-(name_width - 3) :]
    padded_name = clean_name.ljust(name_width)

    return f"{padded_name} ... {bar} {pct:3d}% ({injections} injection {infections} infection)"


def is_probably_binary(sample_bytes: bytes) -> bool:
    """Detecta arquivos binários procurando bytes nulos nos primeiros 8 KB (exceto UTF-16/32 BOM)."""
    if not sample_bytes:
        return False
    if sample_bytes.startswith((b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return False
    return b"\x00" in sample_bytes[:8192]


def detect_encoding_from_sample(sample_bytes: bytes) -> Tuple[str, str, bool]:
    """Determina a codificação ideal e a estratégia de erro a partir de uma amostra inicial."""
    if sample_bytes.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig", "replace", False
    if sample_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16", "replace", False

    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            sample_bytes.decode(enc)
            return enc, "replace", False
        except UnicodeDecodeError:
            continue

    return "utf-8", "replace", True


def decode_text_safely(raw_bytes: bytes) -> Tuple[str, str, bool]:
    """Compatibilidade para decodificação direta em memória quando necessário."""
    enc, err_mode, had_warn = detect_encoding_from_sample(raw_bytes[:16384])
    try:
        return raw_bytes.decode(enc), enc, had_warn
    except UnicodeDecodeError:
        return raw_bytes.decode("utf-8", errors=err_mode), "utf-8 (replace)", True


def _sanitize_control_chars(value: str) -> str:
    """Neutraliza caracteres invisíveis Unicode e controles ANSI/ASCII (ex.: ESC \\x1b)."""
    replaced = (
        value.replace("\u200b", "<ZWSP>")
        .replace("\u200c", "<ZWNJ>")
        .replace("\u200d", "<ZWJ>")
        .replace("\u202e", "<RLO>")
        .replace("\u202d", "<LRO>")
        .replace("\x1b", "<ESC>")
        .replace("\x07", "<BEL>")
    )
    out_chars: List[str] = []
    for ch in replaced:
        code = ord(ch)
        if (0 <= code < 32 and ch != "\t") or code == 127:
            out_chars.append(f"<0x{code:02X}>")
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def _clean_line_snippet(raw_line: str, max_len: int = 180) -> str:
    visible = _sanitize_control_chars(raw_line.strip())
    if len(visible) > max_len:
        return visible[: max_len - 3] + "..."
    return visible


_TOKEN_VALUE_RE = re.compile(
    r"\b(?:gh[porus]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}|AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[0-9A-Za-z-]{24,})\b"
)

_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"^\s*(?:(?:export|set)\s+)?[\"']?[A-Za-z_][A-Za-z0-9_]*"
    r"(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD)[A-Za-z0-9_]*[\"']?"
    r"\s*[:=]\s*[\"']?[A-Za-z0-9_./+=-]{8,}[\"']?\s*,?\s*(?:#.*)?$",
    re.IGNORECASE,
)


def _redact_token_values(text: str) -> str:
    """Keep credential values out of findings and exported scan reports."""
    return _TOKEN_VALUE_RE.sub("[REDACTED TOKEN]", text)


class SkillScanner:
    """Scanner heurístico principal separado da camada de interface."""

    def __init__(
        self,
        rules: Optional[Sequence[RuleDefinition]] = None,
        rule_store: Optional[RuleStore] = None,
        config: Optional[ScanConfig] = None,
        freezer_vault: Optional[FreezerVault] = None,
    ) -> None:
        self.config = config or ScanConfig()
        self.rule_store = rule_store
        self._link_exceptions = rule_store.load_exceptions() if rule_store is not None else []
        self.freezer_vault = freezer_vault or (
            FreezerVault(data_dir=rule_store.data_dir)
            if (rule_store is not None and self.config.auto_freeze_suspicious)
            else None
        )
        if rules is not None:
            self.rules = [r for r in rules if r.enabled]
        elif rule_store is not None:
            self.rules = rule_store.get_all_rules(only_enabled=True)
        else:
            from suiteplay.builtin_rules import get_builtin_rules

            self.rules = [r for r in get_builtin_rules() if r.enabled]

        if not self.config.scan_prompt_injection:
            self.rules = [r for r in self.rules if r.category != Category.PROMPT_INJECTION]

        self._blacklist_rule_ids = {
            r.id for r in self.rules
            if r.category == Category.SUSPICIOUS_LINKS and not r.is_builtin
            and r.entry_type in {"domain", "url"}
        }

        self._singleline_rules: List[Tuple[RuleDefinition, re.Pattern[str]]] = []
        self._multiline_rules: List[Tuple[RuleDefinition, re.Pattern[str]]] = []
        for rule in self.rules:
            try:
                compiled = compile_rule_pattern(rule)
                if rule.multiline:
                    self._multiline_rules.append((rule, compiled))
                else:
                    self._singleline_rules.append((rule, compiled))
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

    def iter_discover_files(
        self,
        targets: Iterable[Path | str],
        cancel_event: Optional[threading.Event] = None,
    ) -> Iterator[Tuple[Path, Path, Optional[str]]]:
        """Gera arquivos elegíveis sob demanda (streaming), tratando falhas de permissão do SO."""
        seen: set[Path] = set()
        ignored_lower = (
            {d.lower() for d in self.config.ignored_dirs}
            if self.config.ignore_default_dirs
            else set()
        )
        protected_lower = set(SYSTEM_PROTECTED_OR_VIRTUAL_DIRS)
        device_roots = {
            os.path.normcase(os.path.normpath(path))
            for path in self.config.separate_device_roots
        }
        freezer_root = self.freezer_vault.freezer_dir.resolve() if self.freezer_vault else None

        effective_max_depth = (
            max(self.config.max_depth, 40)
            if self.config.full_system_mode
            else self.config.max_depth
        )

        for raw_target in targets:
            if cancel_event and cancel_event.is_set():
                return

            target_path = Path(str(raw_target).strip().strip('"').strip("'")).expanduser()
            try:
                if target_path.is_symlink():
                    continue
                if not target_path.exists():
                    continue
                resolved_target = target_path.resolve()
            except OSError:
                continue

            if freezer_root and (resolved_target == freezer_root or freezer_root in resolved_target.parents):
                continue

            if resolved_target.is_file():
                if resolved_target not in seen:
                    seen.add(resolved_target)
                    yield (resolved_target, resolved_target.parent, None)
                continue

            if resolved_target.is_dir():
                base_parts_len = len(resolved_target.parts)
                for root, dirs, files in os.walk(
                    resolved_target,
                    topdown=True,
                    followlinks=False,
                    onerror=lambda _err: None,
                ):
                    if cancel_event and cancel_event.is_set():
                        return

                    root_path = Path(root)
                    current_depth = len(root_path.parts) - base_parts_len

                    if self.config.full_system_mode and str(root_path) == "/System/Volumes":
                        dirs[:] = [d for d in dirs if d != "Data"]

                    dirs[:] = [
                        d
                        for d in dirs
                        if d.lower() not in protected_lower
                        and (not ignored_lower or d.lower() not in ignored_lower)
                        and os.path.normcase(os.path.normpath(str(root_path / d))) not in device_roots
                        and not (freezer_root and (root_path / d).resolve() == freezer_root)
                    ]

                    if not self.config.include_subfolders:
                        dirs[:] = []
                    elif current_depth >= effective_max_depth:
                        dirs[:] = []

                    for fname in sorted(files):
                        if cancel_event and cancel_event.is_set():
                            return
                        fpath = root_path / fname
                        if fpath.is_symlink():
                            continue
                        if not self._is_supported_file(fpath):
                            continue
                        try:
                            resolved_file = fpath.resolve()
                        except OSError:
                            continue
                        if resolved_file in seen:
                            continue
                        seen.add(resolved_file)
                        yield (resolved_file, resolved_target, None)

    def discover_files(
        self,
        targets: Iterable[Path | str],
        cancel_event: Optional[threading.Event] = None,
    ) -> List[Tuple[Path, Path, Optional[str]]]:
        return list(self.iter_discover_files(targets, cancel_event=cancel_event))

    def scan_file(
        self,
        file_path: Path,
        base_dir: Optional[Path] = None,
        file_progress_callback: Optional[FileProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> FileScanResult:
        """Varre 100% das linhas do arquivo em streaming (sem truncar arquivos grandes)."""
        rel_path = str(file_path.name)
        if base_dir is not None:
            try:
                rel_path = str(file_path.relative_to(base_dir))
            except ValueError:
                rel_path = str(file_path)

        try:
            size_bytes = file_path.stat().st_size
        except OSError as exc:
            return FileScanResult(
                file_path=str(file_path),
                relative_path=rel_path,
                size_bytes=0,
                error=f"Could not access file metadata: {exc}",
            )

        # Só aplica limite de tamanho se o usuário explicitamente configurou max_file_size_bytes > 0
        if self.config.max_file_size_bytes > 0 and size_bytes > self.config.max_file_size_bytes:
            max_mb = self.config.max_file_size_bytes / (1024 * 1024)
            return FileScanResult(
                file_path=str(file_path),
                relative_path=rel_path,
                size_bytes=size_bytes,
                skipped=True,
                skip_reason=f"Arquivo excede o limite manual ({size_bytes} bytes > {max_mb:.2f} MB).",
            )

        try:
            with file_path.open("rb") as bfh:
                sample = bfh.read(16384)
        except OSError as exc:
            return FileScanResult(
                file_path=str(file_path),
                relative_path=rel_path,
                size_bytes=size_bytes,
                error=f"Erro de leitura do arquivo: {exc}",
            )

        if is_probably_binary(sample):
            return FileScanResult(
                file_path=str(file_path),
                relative_path=rel_path,
                size_bytes=size_bytes,
                skipped=True,
                skip_reason="Binary file skipped for safety.",
            )

        encoding_used, err_mode, had_warnings = detect_encoding_from_sample(sample)
        result = FileScanResult(
            file_path=str(file_path),
            relative_path=rel_path,
            size_bytes=size_bytes,
            encoding_used=encoding_used,
            had_decoding_warnings=had_warnings,
        )

        if file_progress_callback:
            file_progress_callback(str(file_path), 0, 0, 0)

        if size_bytes == 0:
            if file_progress_callback:
                file_progress_callback(str(file_path), 100, 0, 0)
            return result

        ext_lower = file_path.suffix.lower()
        active_single = [
            (r, rx)
            for r, rx in self._singleline_rules
            if not r.file_extensions or ext_lower in {e.lower() for e in r.file_extensions}
        ]
        active_multi = [
            (r, rx)
            for r, rx in self._multiline_rules
            if not r.file_extensions or ext_lower in {e.lower() for e in r.file_extensions}
        ]

        seen_keys: set[Tuple[str, int, str]] = set()
        inj_live = 0
        inf_live = 0

        # Janela deslizante de 35 linhas para regras multiline (ex.: comentários HTML <!-- ... -->)
        rolling_window: Deque[Tuple[int, str]] = collections.deque(maxlen=35)
        plugin_chunks: List[str] = [] if self._plugins else []

        bytes_estimate = 0
        last_reported_pct = 0

        def _record_finding(rule: RuleDefinition, line_no: int, col_no: int, raw_line: str, matched_str: str) -> None:
            nonlocal inj_live, inf_live
            if rule.id == "SP-OBF-002" and _CREDENTIAL_ASSIGNMENT_RE.fullmatch(raw_line):
                return
            if rule.category == Category.SUSPICIOUS_LINKS and link_matches_exception(matched_str, self._link_exceptions):
                return
            matched_preview = matched_str[:120] + ("..." if len(matched_str) > 120 else "")
            dedup_key = (rule.id, line_no, matched_preview)
            if dedup_key in seen_keys:
                return
            seen_keys.add(dedup_key)

            if rule.category == Category.PROMPT_INJECTION:
                inj_live += 1
            else:
                inf_live += 1

            result.findings.append(
                Finding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    category=rule.category,
                    description=rule.description,
                    guidance=rule.guidance,
                    file_path=str(file_path),
                    line_number=line_no,
                    column_number=col_no,
                    snippet=_clean_line_snippet(_redact_token_values(raw_line)),
                    matched_text=_sanitize_control_chars(_redact_token_values(matched_preview)),
                    source=rule.source,
                )
            )

        def _scan_multiline_window() -> None:
            if not active_multi or not rolling_window:
                return
            win_lines = list(rolling_window)
            block_text = "\n".join(text_ln for _, text_ln in win_lines)
            offsets = [0]
            for idx_c, ch in enumerate(block_text):
                if ch == "\n":
                    offsets.append(idx_c + 1)
            for rule, rx in active_multi:
                for m in rx.finditer(block_text):
                    rel_idx = bisect.bisect_right(offsets, m.start()) - 1
                    real_line_no, real_line_str = win_lines[max(0, min(rel_idx, len(win_lines) - 1))]
                    col_no = (m.start() - offsets[rel_idx]) + 1
                    _record_finding(rule, real_line_no, col_no, real_line_str, m.group(0))

        try:
            with file_path.open("r", encoding=encoding_used, errors=err_mode, newline="") as tfh:
                for line_num, raw_line in enumerate(tfh, start=1):
                    if cancel_event and cancel_event.is_set():
                        result.skipped = True
                        return result

                    bytes_estimate += len(raw_line.encode("utf-8", errors="ignore"))
                    line_clean = raw_line.rstrip("\r\n")

                    if self._plugins:
                        plugin_chunks.append(raw_line)

                    # 1. Varre a linha inteira contra todas as regras single-line
                    for rule, regex in active_single:
                        for match in regex.finditer(line_clean):
                            _record_finding(
                                rule,
                                line_num,
                                match.start() + 1,
                                line_clean,
                                match.group(0),
                            )

                    # 2. Alimenta janela deslizante para regras multiline a cada 15 linhas
                    if active_multi:
                        rolling_window.append((line_num, line_clean))
                        if line_num % 15 == 0:
                            _scan_multiline_window()

                    # 3. Atualiza barra de progresso real dentro do arquivo (ex.: a cada >= 5% de avanço)
                    if file_progress_callback and size_bytes > 0:
                        pct = min(99, int((bytes_estimate / size_bytes) * 100))
                        if pct >= last_reported_pct + 5:
                            last_reported_pct = pct
                            file_progress_callback(str(file_path), pct, inj_live, inf_live)

                # Varre o restante da janela multiline no fim do arquivo
                if active_multi and rolling_window:
                    _scan_multiline_window()

        except OSError as exc:
            result.error = f"Erro durante varredura em streaming: {exc}"
            return result

        # Plugins Python opcionais (somente quando explicitamente aprovados e ativados)
        if self._plugins and plugin_chunks:
            full_text = "".join(plugin_chunks)
            all_lines = full_text.splitlines()
            for plugin_name, plugin_fn in self._plugins:
                try:
                    plugin_findings = plugin_fn(str(file_path), full_text) or []
                    for item in plugin_findings:
                        if not isinstance(item, dict):
                            continue
                        sev_raw = str(item.get("severity", "low")).lower()
                        sev = Severity(sev_raw) if sev_raw in {s.value for s in Severity} else Severity.LOW
                        line_no = item.get("line_number")
                        raw_snip = (
                            all_lines[int(line_no) - 1]
                            if isinstance(line_no, int) and 1 <= int(line_no) <= len(all_lines)
                            else ""
                        )
                        snippet = _clean_line_snippet(_redact_token_values(str(item.get("snippet") or raw_snip)))
                        result.findings.append(
                            Finding(
                                rule_id=str(item.get("rule_id", f"PLG-{plugin_name}")),
                                rule_name=str(item.get("rule_name", f"Plugin {plugin_name}")),
                                severity=sev,
                                category=Category.PLUGIN,
                                description=str(item.get("description", "Indicator reported by a local plugin.")),
                                guidance=str(item.get("guidance", "Revise o trecho reportado pelo plugin local.")),
                                file_path=str(file_path),
                                line_number=int(line_no) if isinstance(line_no, int) else None,
                                column_number=None,
                                snippet=snippet,
                                matched_text=_sanitize_control_chars(_redact_token_values(str(item.get("matched_text", ""))[:120])),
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
                            description=f"Local plugin '{plugin_name}' raised an exception: {exc}",
                            guidance="Review the local plugin code in the Suite Play data directory.",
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

        if file_progress_callback:
            file_progress_callback(
                str(file_path),
                100,
                result.injection_count,
                result.infection_count,
            )

        # A lista negra exige bloqueio mesmo com um único indicador.
        blacklist_findings = [f for f in result.findings if f.rule_id in self._blacklist_rule_ids]
        if (
            (result.freeze_recommended or blacklist_findings)
            and self.config.auto_freeze_suspicious
            and self.freezer_vault is not None
            and not (cancel_event and cancel_event.is_set())
        ):
            frozen_ok, freeze_msg, freeze_entry = self.freezer_vault.freeze_file(
                target_path=file_path,
                injection_count=result.injection_count,
                infection_count=result.infection_count,
                rules_triggered=[f.rule_id for f in result.findings],
                nullify_blacklist=bool(blacklist_findings),
            )
            result.is_frozen = frozen_ok
            result.freeze_message = freeze_msg
            if freeze_entry is not None:
                result.freeze_id = freeze_entry.freeze_id
        elif result.has_findings and self.config.auto_freeze_suspicious:
            result.freeze_message = "Review alert: insufficient evidence for automatic freezing."

        return result

    def scan_targets(
        self,
        targets: Sequence[Path | str],
        progress_callback: Optional[ProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
        live_result_callback: Optional[LiveResultCallback] = None,
        file_progress_callback: Optional[FileProgressCallback] = None,
        discovery_callback: Optional[DiscoveryCallback] = None,
    ) -> ScanReport:
        """Executa o scanner dividido nas Etapas:
        1. Mapeia no SO do usuário todos os arquivos elegíveis (.md, .txt, .yaml, .yml, .json,
           .py, .js, .ts, SKILL.md, AGENTS.md, .cursorrules, etc.) preenchendo os contadores por tipo.
        2. Analisa cada arquivo linha por linha atualizando os resultados em tempo real e
           economizando memória RAM em varreduras massivas.
        Pode ser interrompido a qualquer instante via `cancel_event` (tecla ESC).
        """
        started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        target_strs = [str(t) for t in targets]
        results: List[FileScanResult] = []
        group_stats = create_empty_group_stats()
        omitted_clean = 0
        retained_clean = 0
        cancelled = False

        # ------------------------------------------------------------------
        # ETAPA 1: Descoberta no SO e contagem por grupo de extensão/skill
        # ------------------------------------------------------------------
        # Armazena apenas strings compactas (caminho_arquivo, base_dir, group_key) para mínimo uso de RAM
        inventory: List[Tuple[str, str, str]] = []
        for idx_disc, (fpath, base_dir, _) in enumerate(
            self.iter_discover_files(targets, cancel_event=cancel_event), start=1
        ):
            if cancel_event and cancel_event.is_set():
                cancelled = True
                break
            g_key = classify_file_group(fpath)
            group_stats[g_key].found += 1
            inventory.append((str(fpath), str(base_dir), g_key))
            if discovery_callback:
                discovery_callback(idx_disc, group_stats, str(fpath))

        if cancel_event and cancel_event.is_set():
            cancelled = True

        # ------------------------------------------------------------------
        # ETAPA 2 & 3: Varredura linha por linha com atualização em tempo real
        # ------------------------------------------------------------------
        total = len(inventory)
        clean_cap = max(0, self.config.compact_clean_limit)

        for idx, (fpath_str, base_str, g_key) in enumerate(inventory, start=1):
            if cancelled or (cancel_event and cancel_event.is_set()):
                cancelled = True
                break

            if progress_callback:
                progress_callback(idx, total, fpath_str)

            file_result = self.scan_file(
                Path(fpath_str),
                base_dir=Path(base_str),
                file_progress_callback=file_progress_callback,
                cancel_event=cancel_event,
            )

            if not file_result.skipped and not file_result.error:
                st = group_stats[g_key]
                st.scanned += 1
                if file_result.has_findings:
                    st.alerted += 1
                    st.injections += file_result.injection_count
                    st.infections += file_result.infection_count
                else:
                    st.clean += 1

            # Retém 100% dos arquivos com alertas/erros e limita objetos limpos excedentes em RAM
            if file_result.has_findings or file_result.skipped or file_result.error:
                results.append(file_result)
            else:
                if clean_cap == 0 or retained_clean < clean_cap:
                    results.append(file_result)
                    retained_clean += 1
                else:
                    omitted_clean += 1

            if live_result_callback:
                live_result_callback(file_result)

        if cancel_event and cancel_event.is_set():
            cancelled = True

        finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return ScanReport(
            started_at=started_at,
            finished_at=finished_at,
            targets=target_strs,
            cancelled=cancelled,
            files=results,
            group_stats=group_stats,
            omitted_clean_files_count=omitted_clean,
        )
