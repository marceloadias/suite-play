"""Gerenciamento local de listas de domínios/URLs, regras declarativas e plugins opcionais do Suite Play.

Regras de segurança deste módulo:
- Armazena dados localmente no diretório de usuário do sistema operacional.
- Nunca apaga ou sobrescreve regras existentes sem confirmação explícita (`overwrite=True`).
- Nunca baixa listas da internet.
- Plugins Python são DESATIVADOS POR PADRÃO e exigem ativação explícita com token de ciência de risco.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import yaml

from suiteplay.builtin_rules import get_builtin_rules
from suiteplay.models import Category, RuleDefinition, Severity
from suiteplay.paths import get_user_data_dir

PLUGIN_CONSENT_TOKEN = "ACEITO_EXECUTAR_PLUGINS_LOCAIS"

_DOMAIN_CANDIDATE_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?::\d{1,5})?$"
)
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")
_INLINE_URL_RE = re.compile(r"\b(?:https?|hxxps?)://[^\s\"')>\]`]+", re.IGNORECASE)


def normalize_link_exception(kind: str, value: str) -> Optional[str]:
    """Normaliza uma exceção exata; não aceita curingas nem prefixos implícitos."""
    raw = refang_indicator(value)
    if not raw or "*" in raw:
        return None
    try:
        if kind == "domain":
            if "://" in raw:
                parts = urlsplit(raw)
                if parts.path not in {"", "/"} or parts.query or parts.fragment or parts.username or parts.password or parts.port is not None:
                    return None
                host = parts.hostname
            else:
                if ":" in raw:
                    return None
                host = raw.strip(".").lower()
            if host and (_DOMAIN_CANDIDATE_RE.fullmatch(host) or re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host)):
                return host.lower().rstrip(".")
            return None
        if kind == "url":
            parts = urlsplit(raw)
            if parts.scheme.lower() not in {"http", "https"} or not parts.hostname or parts.username or parts.password or parts.fragment:
                return None
            port = f":{parts.port}" if parts.port is not None else ""
            return urlunsplit((parts.scheme.lower(), parts.hostname.lower() + port, parts.path or "/", parts.query, ""))
    except ValueError:
        return None
    return None


def link_matches_exception(matched_text: str, exceptions: List[Dict[str, str]]) -> bool:
    """Aplica exceções apenas ao endereço exato presente no alerta de link."""
    match = _INLINE_URL_RE.search(matched_text)
    if not match:
        return False
    url = match.group(0).rstrip(".,;")
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return False
    exact_url = normalize_link_exception("url", url)
    return any(
        (item["kind"] == "domain" and host == item["value"])
        or (item["kind"] == "url" and exact_url == item["value"])
        for item in exceptions
    )


def refang_indicator(raw: str) -> str:
    """Converte indicadores 'defanged' comuns em listas de vírus (hxxps://, [.], (.)) para formato padrão."""
    cleaned = raw.strip().strip("`'\"")
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    return cleaned.strip()


def build_rule_dict_from_indicator(
    indicator: str,
    source: str,
    notes: str = "",
    severity: str = "high",
    explicit_id: Optional[str] = None,
    explicit_name: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Converte um link ou domínio puro (vindo de TXT, MD, CSV ou JSON simples) em dicionário de RuleDefinition."""
    norm = refang_indicator(indicator)
    if not norm or len(norm) < 4:
        return None

    # Verifica se é URL com caminho específico ou domínio raiz
    entry_type = "domain"
    pattern = norm
    if re.match(r"^https?://", norm, flags=re.IGNORECASE):
        without_scheme = re.sub(r"^https?://", "", norm, flags=re.IGNORECASE)
        host_and_rest = without_scheme.split("/", 1)
        host_part = host_and_rest[0].strip()
        rest_path = host_and_rest[1].strip() if len(host_and_rest) > 1 else ""
        if rest_path:
            entry_type = "url"
            pattern = norm
        else:
            entry_type = "domain"
            pattern = host_part
    else:
        host_candidate = norm.strip("/")
        if "/" in host_candidate:
            entry_type = "url"
            pattern = f"https://{host_candidate}"
        elif _DOMAIN_CANDIDATE_RE.match(host_candidate) or re.match(
            r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$", host_candidate
        ):
            entry_type = "domain"
            pattern = host_candidate
        else:
            return None

    short_hash = hashlib.sha256(f"{entry_type}:{pattern.lower()}".encode("utf-8")).hexdigest()[:8].upper()
    rule_id = explicit_id or f"USR-LNK-{short_hash}"
    label_preview = pattern[:42] + ("..." if len(pattern) > 42 else "")
    note_clean = notes.strip() or "Link/domínio suspeito adicionado pelo usuário."

    return {
        "id": rule_id,
        "name": explicit_name or f"Link/Domínio bloqueado: {label_preview}",
        "entry_type": entry_type,
        "pattern": pattern,
        "severity": severity,
        "category": Category.SUSPICIOUS_LINKS.value,
        "description": f"Correspondência com lista local de links/domínios suspeitos ({source}).",
        "guidance": f"{note_clean} Verifique a procedência deste endereço antes de confiar no arquivo.",
        "notes": note_clean,
        "source": source,
        "enabled": True,
    }


def extract_rules_from_text_or_markdown(
    content: str,
    source: str,
    is_markdown: bool = False,
) -> List[Dict[str, Any]]:
    """Extrai links e domínios suspeitos de arquivos .TXT ou .MD (listas, tabelas, links Markdown ou 1 por linha)."""
    extracted: List[Dict[str, Any]] = []
    seen_patterns: set[str] = set()

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Ignora comentários puros (# em TXT, títulos Markdown '# ', '//' ou ';')
        if line.startswith(("//", ";")):
            continue
        if line.startswith("#"):
            continue
        # Ignora separadores de tabela Markdown |---|---|
        if is_markdown and re.match(r"^\|?[\s:-]+\|[\s|:-]*$", line):
            continue

        inline_note = ""
        if " # " in line:
            line, inline_note = line.split(" # ", 1)
            line = line.strip()
            inline_note = inline_note.strip()

        # 1. Links no formato Markdown [observação](https://...)
        md_matches = list(_MD_LINK_RE.finditer(line))
        if md_matches:
            for m in md_matches:
                label_note = m.group(1).strip() or inline_note
                target_url = m.group(2).strip()
                item = build_rule_dict_from_indicator(target_url, source=source, notes=label_note)
                if item and item["pattern"].lower() not in seen_patterns:
                    seen_patterns.add(item["pattern"].lower())
                    extracted.append(item)
            continue

        # 2. Tabelas Markdown | link_ou_dominio | observação |
        if "|" in line:
            cells = [c.strip().strip("`") for c in line.strip("|").split("|") if c.strip()]
            if cells:
                first_cell = re.sub(r"^[-*+]\s+", "", cells[0]).strip()
                cell_note = " — ".join(cells[1:]) if len(cells) > 1 else inline_note
                item = build_rule_dict_from_indicator(first_cell, source=source, notes=cell_note)
                if item and item["pattern"].lower() not in seen_patterns:
                    seen_patterns.add(item["pattern"].lower())
                    extracted.append(item)
                    continue

        # 3. URLs diretas dentro da linha (https://... ou hxxps://... com [.] defanged)
        line_refanged = (
            re.sub(r"\bhxxps://", "https://", line, flags=re.IGNORECASE)
            .replace("[.]", ".")
            .replace("(.)", ".")
        )
        line_refanged = re.sub(r"\bhxxp://", "http://", line_refanged, flags=re.IGNORECASE)
        url_matches = _INLINE_URL_RE.findall(line_refanged)
        if url_matches:
            for u in url_matches:
                u_clean = u.rstrip(".,;)>]")
                item = build_rule_dict_from_indicator(u_clean, source=source, notes=inline_note)
                if item and item["pattern"].lower() not in seen_patterns:
                    seen_patterns.add(item["pattern"].lower())
                    extracted.append(item)
            continue

        # 4. Domínio puro em linha ou item de lista (- dominio.com, * dominio.com, 1. dominio.com)
        cleaned_bullet = re.sub(r"^(?:[-*+]|\d+\.)\s+", "", line).strip().strip("`")
        # Permite formato "dominio.com - observação"
        if " - " in cleaned_bullet:
            cand_part, extra_note = cleaned_bullet.split(" - ", 1)
            cleaned_bullet = cand_part.strip()
            inline_note = extra_note.strip() or inline_note

        item = build_rule_dict_from_indicator(cleaned_bullet, source=source, notes=inline_note)
        if item and item["pattern"].lower() not in seen_patterns:
            seen_patterns.add(item["pattern"].lower())
            extracted.append(item)

    return extracted


def compile_rule_pattern(rule: RuleDefinition) -> re.Pattern[str]:
    """Converte uma RuleDefinition declarativa (regex, domain, url ou literal) em regex compilada."""
    flags = re.UNICODE
    if not rule.case_sensitive:
        flags |= re.IGNORECASE
    if rule.multiline:
        flags |= re.MULTILINE

    raw = rule.pattern.strip()
    if not raw:
        raise ValueError(f"A regra '{rule.id}' não possui padrão configurado.")

    if rule.entry_type == "domain":
        cleaned = re.sub(r"^https?://", "", raw, flags=re.IGNORECASE).strip("/")
        escaped = re.escape(cleaned)
        expr = rf"https?://(?:[\w.-]+\.)?{escaped}(?::\d{{1,5}})?(?:/[^\s\"')>\]]*)?"
    elif rule.entry_type == "url":
        escaped = re.escape(raw[:-1]) + r"/?" if raw.endswith("/") and raw.count("/") == 3 else re.escape(raw)
        expr = rf"{escaped}(?=$|[\s\"')>\],;.!?])"
    elif rule.entry_type == "literal":
        expr = re.escape(raw)
    else:
        expr = raw

    return re.compile(expr, flags)


class RuleStore:
    """Persistência local segura para regras personalizadas, listas suspeitas e configurações."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.data_dir = get_user_data_dir(data_dir)
        self.custom_rules_file = self.data_dir / "custom_rules.json"
        self.exceptions_file = self.data_dir / "exceptions.json"
        self.settings_file = self.data_dir / "settings.json"
        self.plugins_dir = self.data_dir / "plugins"
        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        """Cria arquivos iniciais apenas se não existirem (preserva dados em atualizações)."""
        if not self.custom_rules_file.exists():
            initial_payload = {
                "schema_version": 1,
                "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "rules": [],
            }
            self.custom_rules_file.write_text(
                json.dumps(initial_payload, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

        if not self.exceptions_file.exists():
            self.exceptions_file.write_text(
                json.dumps({"schema_version": 1, "items": []}, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

        if not self.settings_file.exists():
            initial_settings = {
                "schema_version": 1,
                "locale": "pt-BR",
                "paypal_official_donation_url": "",
                "plugins_enabled": False,
                "approved_plugin_hashes": {},
                "full_os_baseline_completed": False,
                "full_os_baseline_completed_at": "",
            }
            self.settings_file.write_text(
                json.dumps(initial_settings, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

    def load_settings(self) -> Dict[str, Any]:
        try:
            data = json.loads(self.settings_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
        return {
            "schema_version": 1,
            "locale": "pt-BR",
            "paypal_official_donation_url": "",
            "plugins_enabled": False,
            "approved_plugin_hashes": {},
            "full_os_baseline_completed": False,
            "full_os_baseline_completed_at": "",
        }

    def save_settings(self, settings: Dict[str, Any]) -> None:
        temporary = self.settings_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(settings, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(temporary, self.settings_file)

    def is_full_os_baseline_completed(self) -> Tuple[bool, str]:
        """Verifica se o sistema operacional inteiro já foi escaneado ao menos uma vez até o fim,
        liberando a opção de verificar arquivos/pastas individuais."""
        settings = self.load_settings()
        done = settings.get("full_os_baseline_completed") is True
        when = str(settings.get("full_os_baseline_completed_at", ""))
        return done, when

    def mark_full_os_baseline_completed(self) -> str:
        """Registra que a varredura completa do SO foi concluída, desbloqueando verificações individuais."""
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        settings = self.load_settings()
        settings["full_os_baseline_completed"] = True
        settings["full_os_baseline_completed_at"] = now_utc
        self.save_settings(settings)
        return now_utc

    def set_builtin_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        """Compatibilidade com clientes antigos: regras nativas agora são imutáveis."""
        return False

    def load_exceptions(self) -> List[Dict[str, str]]:
        try:
            payload = json.loads(self.exceptions_file.read_text(encoding="utf-8"))
            raw_items = payload.get("items", []) if isinstance(payload, dict) else []
            if not isinstance(raw_items, list):
                return []
            entries = []
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("kind", ""))
                value = str(item.get("value", ""))
                if normalize_link_exception(kind, value) != value:
                    continue
                entries.append({
                    "id": str(item.get("id", "")), "kind": kind, "value": value,
                    "reason": str(item.get("reason", "")), "created_at": str(item.get("created_at", "")),
                })
            return entries
        except (OSError, ValueError, TypeError):
            return []

    def _save_exceptions(self, entries: List[Dict[str, str]]) -> None:
        temporary = self.exceptions_file.with_suffix(".tmp")
        temporary.write_text(
            json.dumps({"schema_version": 1, "items": entries}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(temporary, self.exceptions_file)

    def add_exception(self, kind: str, value: str, reason: str = "") -> Tuple[bool, str]:
        normalized = normalize_link_exception(kind, value)
        if normalized is None:
            return False, "Exceção inválida. Use um domínio exato ou URL HTTP(S) exata, sem curingas."
        entries = self.load_exceptions()
        if any(item["kind"] == kind and item["value"] == normalized for item in entries):
            return False, "Esta exceção já existe."
        exception_id = "EXC-" + hashlib.sha256(f"{kind}:{normalized}".encode("utf-8")).hexdigest()[:12].upper()
        entries.append({
            "id": exception_id, "kind": kind, "value": normalized,
            "reason": reason.strip(),
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        self._save_exceptions(entries)
        return True, f"Exceção {exception_id} adicionada para {kind}: {normalized}."

    def remove_exception(self, exception_id: str) -> Tuple[bool, str]:
        entries = self.load_exceptions()
        remaining = [item for item in entries if item["id"] != exception_id]
        if len(remaining) == len(entries):
            return False, f"Exceção '{exception_id}' não encontrada."
        self._save_exceptions(remaining)
        return True, f"Exceção '{exception_id}' removida."

    def load_custom_rules(self) -> List[RuleDefinition]:
        if not self.custom_rules_file.exists():
            return []
        try:
            payload = json.loads(self.custom_rules_file.read_text(encoding="utf-8"))
            raw_rules = payload.get("rules", []) if isinstance(payload, dict) else payload
            rules = [RuleDefinition.from_dict(item, default_builtin=False) for item in raw_rules]
            for rule in rules:
                rule.is_builtin = False
            return rules
        except (OSError, json.JSONDecodeError, KeyError):
            return []

    def save_custom_rules(self, rules: List[RuleDefinition]) -> None:
        payload = {
            "schema_version": 1,
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rules": [r.to_dict() for r in rules],
        }
        temporary = self.custom_rules_file.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(temporary, self.custom_rules_file)

    def _load_custom_rules_for_update(self) -> List[RuleDefinition]:
        if not self.custom_rules_file.exists():
            return []
        payload = json.loads(self.custom_rules_file.read_text(encoding="utf-8"))
        raw_rules = payload.get("rules") if isinstance(payload, dict) else payload
        if not isinstance(raw_rules, list) or not all(isinstance(item, dict) for item in raw_rules):
            raise ValueError("Invalid custom_rules.json; existing data was not changed.")
        rules = [RuleDefinition.from_dict(item, default_builtin=False) for item in raw_rules]
        for rule in rules:
            rule.is_builtin = False
        return rules

    def _prepare_custom_rule(self, rule: RuleDefinition, builtin_ids: Optional[set[str]] = None) -> Tuple[bool, str]:
        rule.is_builtin = False
        if rule.entry_type not in {"domain", "url"} or rule.category != Category.SUSPICIOUS_LINKS:
            return False, "Somente links e domínios podem ser adicionados à lista de bloqueio."
        if rule.id.upper().startswith("SP-"):
            return False, "Códigos SP-* são reservados para regras nativas do Suite Play."
        normalized = normalize_link_exception(rule.entry_type, rule.pattern)
        if normalized is None:
            return False, "Indicador inválido. Use um domínio ou URL HTTP(S) sem curingas."
        rule.pattern = normalized
        try:
            compile_rule_pattern(rule)
        except (re.error, ValueError) as exc:
            return False, f"Padrão inválido na regra '{rule.id}': {exc}"
        if rule.id in (builtin_ids if builtin_ids is not None else {r.id for r in get_builtin_rules()}):
            return False, f"O código '{rule.id}' pertence a uma regra nativa do Suite Play."
        return True, ""

    def get_all_rules(self, only_enabled: bool = False) -> List[RuleDefinition]:
        builtins = get_builtin_rules()
        builtin_ids = {r.id for r in builtins}
        custom = [
            r for r in self.load_custom_rules()
            if r.id not in builtin_ids
            and not r.id.upper().startswith("SP-")
            and r.entry_type in {"domain", "url"}
            and r.category == Category.SUSPICIOUS_LINKS
            and normalize_link_exception(r.entry_type, r.pattern) is not None
        ]
        all_rules = builtins + custom
        if only_enabled:
            return [r for r in all_rules if r.enabled]
        return all_rules

    def add_or_update_custom_rule(
        self, rule: RuleDefinition, overwrite: bool = False
    ) -> Tuple[bool, str]:
        valid, message = self._prepare_custom_rule(rule)
        if not valid:
            return False, message
        try:
            custom_rules = self._load_custom_rules_for_update()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return False, f"Não foi possível ler custom_rules.json; dados preservados: {exc}"
        existing_idx = next((i for i, r in enumerate(custom_rules) if r.id == rule.id), None)

        if existing_idx is not None and not overwrite:
            return (
                False,
                f"Já existe uma regra personalizada com código '{rule.id}'. Confirme a substituição para editar.",
            )

        if existing_idx is not None:
            custom_rules[existing_idx] = rule
            action_msg = f"Regra '{rule.id}' atualizada com sucesso."
        else:
            custom_rules.append(rule)
            action_msg = f"Regra '{rule.id}' adicionada com sucesso."

        self.save_custom_rules(custom_rules)
        return True, action_msg

    def toggle_rule(self, rule_id: str, enabled: Optional[bool] = None) -> Tuple[bool, str]:
        builtin_ids = {r.id for r in get_builtin_rules()}
        if rule_id in builtin_ids:
            return False, f"Regra nativa '{rule_id}' é protegida e não pode ser desativada."

        custom_rules = self.load_custom_rules()
        for rule in custom_rules:
            if rule.id == rule_id:
                rule.enabled = (not rule.enabled) if enabled is None else enabled
                self.save_custom_rules(custom_rules)
                estado = "ativada" if rule.enabled else "desativada"
                return True, f"Regra personalizada '{rule_id}' {estado}."

        return False, f"Regra '{rule_id}' não encontrada."

    def remove_custom_rule(self, rule_id: str) -> Tuple[bool, str]:
        if rule_id in {r.id for r in get_builtin_rules()}:
            return False, f"Regra nativa '{rule_id}' é protegida e não pode ser removida."
        custom_rules = self.load_custom_rules()
        filtered = [r for r in custom_rules if r.id != rule_id]
        if len(filtered) == len(custom_rules):
            return False, f"Regra personalizada '{rule_id}' não encontrada (regras nativas podem apenas ser desativadas)."
        self.save_custom_rules(filtered)
        return True, f"Regra personalizada '{rule_id}' removida."

    def export_custom_rules(self, destination: Path, fmt: str = "json", overwrite: bool = False) -> Tuple[bool, str]:
        if destination.exists() and not overwrite:
            return False, f"O arquivo '{destination}' já existe. Confirme a sobrescrita antes de exportar."

        rules = self.load_custom_rules()
        fmt_clean = fmt.lower().strip()
        destination.parent.mkdir(parents=True, exist_ok=True)

        if fmt_clean == "json":
            payload = {
                "exported_by": "Suite Play (suiteplay.app)",
                "exported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "count": len(rules),
                "rules": [r.to_dict() for r in rules],
            }
            destination.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        elif fmt_clean == "csv":
            fieldnames = [
                "id",
                "name",
                "entry_type",
                "pattern",
                "severity",
                "category",
                "description",
                "guidance",
                "enabled",
                "source",
                "added_at",
                "notes",
            ]
            with destination.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=fieldnames)
                writer.writeheader()
                for r in rules:
                    row = {k: r.to_dict().get(k, "") for k in fieldnames}
                    writer.writerow(row)
        elif fmt_clean == "txt":
            lines_out = [
                "# Lista de links e domínios personalizados — Suite Play (suiteplay.app)",
                f"# Exportado em: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
            ]
            for r in rules:
                note_suffix = f" # {r.notes}" if r.notes else ""
                lines_out.append(f"{r.pattern}{note_suffix}")
            destination.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
        elif fmt_clean == "md":
            lines_out = [
                "# Lista Personalizada de Links e Padrões — Suite Play (`suiteplay.app`)",
                "",
                "| Padrão / Link | Tipo | Severidade | Origem | Observação |",
                "|---|---|---|---|---|",
            ]
            for r in rules:
                lines_out.append(
                    f"| `{r.pattern}` | {r.entry_type} | {r.severity.value} | {r.source} | {r.notes or r.description} |"
                )
            destination.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
        else:
            return False, f"Formato de exportação não suportado: '{fmt}'. Use 'json', 'csv', 'txt' ou 'md'."

        return True, f"{len(rules)} regra(s) personalizada(s) exportada(s) para '{destination}'."

    def import_rules_from_file(
        self,
        source_file: Path,
        overwrite_existing: bool = False,
        default_source_label: Optional[str] = None,
        progress_callback: Optional[Callable[[int, int, int, int, str, bool], None]] = None,
    ) -> Tuple[int, int, List[str]]:
        """Importa listas de links suspeitos ou regras declarativas a partir de:
        .CSV, .MD, .MARKDOWN, .TXT, .JSON, .YAML ou .YML."""
        if not source_file.exists():
            return 0, 1, [f"Arquivo de origem não encontrado: {source_file}"]

        suffix = source_file.suffix.lower()
        origin_fallback = default_source_label or f"Importado de {source_file.name}"
        raw_items: List[Dict[str, Any]] = []
        messages: List[str] = []

        try:
            content = source_file.read_text(encoding="utf-8-sig")
            if suffix == ".json":
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    file_origin = parsed.get("source") or origin_fallback
                    for item in parsed.get("rules", []):
                        if isinstance(item, dict):
                            item.setdefault("source", file_origin)
                            raw_items.append(item)
                        elif isinstance(item, str):
                            conv = build_rule_dict_from_indicator(item, source=file_origin)
                            if conv:
                                raw_items.append(conv)
                    # Suporta também {"links": [...], "domains": [...], "urls": [...]}
                    for list_key in ("links", "domains", "urls", "indicators"):
                        for entry in parsed.get(list_key, []):
                            if isinstance(entry, str):
                                conv = build_rule_dict_from_indicator(entry, source=file_origin)
                                if conv:
                                    raw_items.append(conv)
                            elif isinstance(entry, dict):
                                entry.setdefault("source", file_origin)
                                raw_items.append(entry)
                elif isinstance(parsed, list):
                    for item in parsed:
                        if isinstance(item, dict):
                            item.setdefault("source", origin_fallback)
                            raw_items.append(item)
                        elif isinstance(item, str):
                            conv = build_rule_dict_from_indicator(item, source=origin_fallback)
                            if conv:
                                raw_items.append(conv)
            elif suffix in {".yaml", ".yml"}:
                parsed = yaml.safe_load(content)
                if isinstance(parsed, dict):
                    file_origin = parsed.get("source") or origin_fallback
                    for item in parsed.get("rules", []):
                        if isinstance(item, dict):
                            item.setdefault("source", file_origin)
                            raw_items.append(item)
                    for list_key in ("links", "domains", "urls", "indicators"):
                        for entry in parsed.get(list_key, []):
                            if isinstance(entry, str):
                                conv = build_rule_dict_from_indicator(entry, source=file_origin)
                                if conv:
                                    raw_items.append(conv)
                elif isinstance(parsed, list):
                    for item in parsed:
                        if isinstance(item, dict):
                            item.setdefault("source", origin_fallback)
                            raw_items.append(item)
                        elif isinstance(item, str):
                            conv = build_rule_dict_from_indicator(item, source=origin_fallback)
                            if conv:
                                raw_items.append(conv)
            elif suffix == ".csv":
                non_comment_lines = [
                    ln for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")
                ]
                if non_comment_lines:
                    first_header_tokens = {
                        tok.strip().strip('"').lower() for tok in non_comment_lines[0].split(",")
                    }
                    known_headers = {
                        "id",
                        "pattern",
                        "url",
                        "link",
                        "domain",
                        "dominio",
                        "domínio",
                        "ioc",
                        "indicador",
                        "host",
                    }
                    if first_header_tokens & known_headers:
                        reader = csv.DictReader(non_comment_lines)
                        for idx, row in enumerate(reader, start=1):
                            clean_row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
                            pat = (
                                clean_row.get("pattern")
                                or clean_row.get("url")
                                or clean_row.get("link")
                                or clean_row.get("domain")
                                or clean_row.get("dominio")
                                or clean_row.get("domínio")
                                or clean_row.get("ioc")
                                or clean_row.get("indicador")
                                or clean_row.get("host")
                                or ""
                            )
                            if not pat:
                                continue
                            note_val = (
                                clean_row.get("notes")
                                or clean_row.get("observacao")
                                or clean_row.get("observação")
                                or clean_row.get("nota")
                                or clean_row.get("motivo")
                                or ""
                            )
                            if not clean_row.get("entry_type"):
                                conv = build_rule_dict_from_indicator(
                                    pat,
                                    source=clean_row.get("source") or origin_fallback,
                                    notes=note_val,
                                    severity=clean_row.get("severity") or "high",
                                    explicit_id=clean_row.get("id") or None,
                                    explicit_name=clean_row.get("name") or None,
                                )
                                if conv:
                                    conv["enabled"] = clean_row.get("enabled", "true").lower() not in {
                                        "false",
                                        "0",
                                        "nao",
                                        "não",
                                    }
                                    raw_items.append(conv)
                                    continue

                            clean_row["pattern"] = refang_indicator(pat)
                            clean_row.setdefault("id", f"USR-CSV-{idx:03d}")
                            clean_row.setdefault("name", f"Item importado ({clean_row['pattern'][:32]})")
                            clean_row.setdefault("entry_type", "domain")
                            clean_row.setdefault("category", Category.SUSPICIOUS_LINKS.value)
                            clean_row.setdefault("severity", Severity.MEDIUM.value)
                            clean_row["notes"] = note_val
                            clean_row["enabled"] = clean_row.get("enabled", "true").lower() not in {
                                "false",
                                "0",
                                "nao",
                                "não",
                            }
                            clean_row["source"] = clean_row.get("source") or origin_fallback
                            raw_items.append(clean_row)
                    else:
                        # CSV simples sem cabeçalho: coluna 1 = link/domínio, coluna 2 opcional = observação
                        simple_reader = csv.reader(non_comment_lines)
                        for row_vals in simple_reader:
                            if not row_vals or not row_vals[0].strip():
                                continue
                            note_val = row_vals[1].strip() if len(row_vals) > 1 else ""
                            conv = build_rule_dict_from_indicator(
                                row_vals[0].strip(),
                                source=origin_fallback,
                                notes=note_val,
                            )
                            if conv:
                                raw_items.append(conv)
            elif suffix in {".txt", ".list", ".ioc"}:
                raw_items.extend(
                    extract_rules_from_text_or_markdown(content, source=origin_fallback, is_markdown=False)
                )
            elif suffix in {".md", ".markdown"}:
                raw_items.extend(
                    extract_rules_from_text_or_markdown(content, source=origin_fallback, is_markdown=True)
                )
            else:
                return (
                    0,
                    1,
                    [
                        f"Extensão '{suffix}' não suportada. Use .csv, .md, .txt, .json, .yaml ou .yml."
                    ],
                )
        except Exception as exc:
            return 0, 1, [f"Falha ao ler arquivo de importação '{source_file.name}': {exc}"]

        try:
            custom_rules = self._load_custom_rules_for_update()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return 0, len(raw_items), [f"Não foi possível ler custom_rules.json; dados preservados: {exc}"]

        existing_by_id = {rule.id: index for index, rule in enumerate(custom_rules)}
        builtin_ids = {rule.id for rule in get_builtin_rules()}
        added = 0
        skipped = 0
        total = len(raw_items)
        for done, item in enumerate(raw_items, start=1):
            indicator = str(item.get("pattern", "")) if isinstance(item, dict) else ""
            accepted = False
            try:
                rule = RuleDefinition.from_dict(item, default_builtin=False)
                if not rule.source or rule.source == "Usuário local":
                    rule.source = origin_fallback
                valid, msg = self._prepare_custom_rule(rule, builtin_ids)
                if valid:
                    indicator = rule.pattern
                existing_idx = existing_by_id.get(rule.id)
                if valid and existing_idx is not None and not overwrite_existing:
                    valid = False
                    msg = f"Já existe uma regra personalizada com código '{rule.id}'. Confirme a substituição para editar."
                if valid:
                    if existing_idx is None:
                        existing_by_id[rule.id] = len(custom_rules)
                        custom_rules.append(rule)
                        msg = f"Regra '{rule.id}' adicionada com sucesso."
                    else:
                        custom_rules[existing_idx] = rule
                        msg = f"Regra '{rule.id}' atualizada com sucesso."
                    added += 1
                    messages.append(f"[OK] {rule.id} (Origem: {rule.source}): {msg}")
                    accepted = True
                else:
                    skipped += 1
                    messages.append(f"[IGNORADO] {rule.id}: {msg}")
            except Exception as exc:
                skipped += 1
                messages.append(f"[ERRO] Item inválido: {exc}")

            if progress_callback is not None:
                progress_callback(done, total, added, skipped, indicator, accepted)

        if added:
            try:
                self.save_custom_rules(custom_rules)
            except OSError as exc:
                return 0, total, [f"Falha ao salvar lista; arquivo anterior preservado: {exc}"]

        return added, skipped, messages

    @staticmethod
    def compute_file_sha256(file_path: Path) -> str:
        digest = hashlib.sha256()
        with file_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def list_available_plugins(self) -> List[Dict[str, Any]]:
        settings = self.load_settings()
        approved: Dict[str, str] = settings.get("approved_plugin_hashes", {})
        items: List[Dict[str, Any]] = []
        for path in sorted(self.plugins_dir.glob("*.py")):
            if path.name.startswith("_"):
                continue
            sha = self.compute_file_sha256(path)
            is_approved = approved.get(path.name) == sha
            items.append(
                {
                    "name": path.name,
                    "path": str(path),
                    "sha256": sha,
                    "approved": is_approved,
                }
            )
        return items

    def approve_plugin(self, plugin_filename: str, explicit_consent_token: str) -> Tuple[bool, str]:
        if explicit_consent_token != PLUGIN_CONSENT_TOKEN:
            return (
                False,
                f"Confirmação de segurança recusada. Informe exatamente '{PLUGIN_CONSENT_TOKEN}' para autorizar plugins.",
            )
        target = self.plugins_dir / plugin_filename
        if not target.exists():
            return False, f"Plugin '{plugin_filename}' não encontrado em '{self.plugins_dir}'."

        sha = self.compute_file_sha256(target)
        settings = self.load_settings()
        approved = settings.get("approved_plugin_hashes", {})
        approved[target.name] = sha
        settings["approved_plugin_hashes"] = approved
        settings["plugins_enabled"] = True
        self.save_settings(settings)
        return True, f"Plugin '{target.name}' aprovado pelo hash SHA-256 ({sha[:12]}...)."

    def disable_all_plugins(self) -> None:
        settings = self.load_settings()
        settings["plugins_enabled"] = False
        self.save_settings(settings)

    def load_verified_plugin_callables(
        self, explicit_runtime_consent: str
    ) -> List[Tuple[str, Callable[[str, str], List[Dict[str, Any]]]]]:
        if explicit_runtime_consent != PLUGIN_CONSENT_TOKEN:
            return []

        settings = self.load_settings()
        if not settings.get("plugins_enabled", False):
            return []

        approved: Dict[str, str] = settings.get("approved_plugin_hashes", {})
        loaded: List[Tuple[str, Callable[[str, str], List[Dict[str, Any]]]]] = []

        for path in sorted(self.plugins_dir.glob("*.py")):
            if path.name.startswith("_"):
                continue
            expected_hash = approved.get(path.name)
            if not expected_hash:
                continue
            current_hash = self.compute_file_sha256(path)
            if current_hash != expected_hash:
                continue

            spec = importlib.util.spec_from_file_location(f"suiteplay_plugin_{path.stem}", path)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                fn = getattr(module, "scan_text", None)
                if callable(fn):
                    loaded.append((path.name, fn))

        return loaded
