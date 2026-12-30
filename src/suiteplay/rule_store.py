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
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import yaml

from suiteplay.builtin_rules import get_builtin_rules
from suiteplay.models import Category, RuleDefinition, Severity
from suiteplay.paths import get_user_data_dir

PLUGIN_CONSENT_TOKEN = "ACEITO_EXECUTAR_PLUGINS_LOCAIS"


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
        escaped = re.escape(raw)
        expr = rf"{escaped}[^\s\"')>\]]*"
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

        if not self.settings_file.exists():
            initial_settings = {
                "schema_version": 1,
                "locale": "pt-BR",
                "disabled_builtin_rules": [],
                "paypal_official_donation_url": "",
                "plugins_enabled": False,
                "approved_plugin_hashes": {},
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
            "disabled_builtin_rules": [],
            "paypal_official_donation_url": "",
            "plugins_enabled": False,
            "approved_plugin_hashes": {},
        }

    def save_settings(self, settings: Dict[str, Any]) -> None:
        self.settings_file.write_text(
            json.dumps(settings, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def set_builtin_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        builtin_ids = {r.id for r in get_builtin_rules()}
        if rule_id not in builtin_ids:
            return False
        settings = self.load_settings()
        disabled = set(settings.get("disabled_builtin_rules", []))
        if enabled:
            disabled.discard(rule_id)
        else:
            disabled.add(rule_id)
        settings["disabled_builtin_rules"] = sorted(disabled)
        self.save_settings(settings)
        return True

    def load_custom_rules(self) -> List[RuleDefinition]:
        if not self.custom_rules_file.exists():
            return []
        try:
            payload = json.loads(self.custom_rules_file.read_text(encoding="utf-8"))
            raw_rules = payload.get("rules", []) if isinstance(payload, dict) else payload
            return [RuleDefinition.from_dict(item, default_builtin=False) for item in raw_rules]
        except (OSError, json.JSONDecodeError, KeyError):
            return []

    def save_custom_rules(self, rules: List[RuleDefinition]) -> None:
        payload = {
            "schema_version": 1,
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rules": [r.to_dict() for r in rules],
        }
        self.custom_rules_file.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def get_all_rules(self, only_enabled: bool = False) -> List[RuleDefinition]:
        settings = self.load_settings()
        disabled_builtins = set(settings.get("disabled_builtin_rules", []))

        builtins = get_builtin_rules()
        for rule in builtins:
            if rule.id in disabled_builtins:
                rule.enabled = False

        all_rules = builtins + self.load_custom_rules()
        if only_enabled:
            return [r for r in all_rules if r.enabled]
        return all_rules

    def add_or_update_custom_rule(
        self, rule: RuleDefinition, overwrite: bool = False
    ) -> Tuple[bool, str]:
        rule.is_builtin = False
        try:
            compile_rule_pattern(rule)
        except (re.error, ValueError) as exc:
            return False, f"Padrão inválido na regra '{rule.id}': {exc}"

        builtin_ids = {r.id for r in get_builtin_rules()}
        if rule.id in builtin_ids:
            return False, f"O código '{rule.id}' pertence a uma regra nativa do Suite Play."

        custom_rules = self.load_custom_rules()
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
            settings = self.load_settings()
            disabled = set(settings.get("disabled_builtin_rules", []))
            currently_enabled = rule_id not in disabled
            target_state = (not currently_enabled) if enabled is None else enabled
            self.set_builtin_rule_enabled(rule_id, target_state)
            estado = "ativada" if target_state else "desativada"
            return True, f"Regra nativa '{rule_id}' {estado}."

        custom_rules = self.load_custom_rules()
        for rule in custom_rules:
            if rule.id == rule_id:
                rule.enabled = (not rule.enabled) if enabled is None else enabled
                self.save_custom_rules(custom_rules)
                estado = "ativada" if rule.enabled else "desativada"
                return True, f"Regra personalizada '{rule_id}' {estado}."

        return False, f"Regra '{rule_id}' não encontrada."

    def remove_custom_rule(self, rule_id: str) -> Tuple[bool, str]:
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
        else:
            return False, f"Formato de exportação não suportado: '{fmt}'. Use 'json' ou 'csv'."

        return True, f"{len(rules)} regra(s) personalizada(s) exportada(s) para '{destination}'."

    def import_rules_from_file(
        self,
        source_file: Path,
        overwrite_existing: bool = False,
        default_source_label: Optional[str] = None,
    ) -> Tuple[int, int, List[str]]:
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
                elif isinstance(parsed, list):
                    for item in parsed:
                        if isinstance(item, dict):
                            item.setdefault("source", origin_fallback)
                            raw_items.append(item)
            elif suffix in {".yaml", ".yml"}:
                parsed = yaml.safe_load(content)
                if isinstance(parsed, dict):
                    file_origin = parsed.get("source") or origin_fallback
                    for item in parsed.get("rules", []):
                        if isinstance(item, dict):
                            item.setdefault("source", file_origin)
                            raw_items.append(item)
                elif isinstance(parsed, list):
                    for item in parsed:
                        if isinstance(item, dict):
                            item.setdefault("source", origin_fallback)
                            raw_items.append(item)
            elif suffix == ".csv":
                reader = csv.DictReader(content.splitlines())
                for idx, row in enumerate(reader, start=1):
                    clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                    if not clean_row.get("pattern"):
                        continue
                    clean_row.setdefault("id", f"USR-CSV-{idx:03d}")
                    clean_row.setdefault("name", f"Item importado ({clean_row['pattern'][:32]})")
                    clean_row.setdefault("entry_type", "domain")
                    clean_row.setdefault("category", Category.SUSPICIOUS_LINKS.value)
                    clean_row.setdefault("severity", Severity.MEDIUM.value)
                    clean_row["enabled"] = clean_row.get("enabled", "true").lower() not in {"false", "0", "nao", "não"}
                    clean_row["source"] = clean_row.get("source") or origin_fallback
                    raw_items.append(clean_row)
            else:
                return 0, 1, [f"Extensão '{suffix}' não suportada. Use .json, .csv, .yaml ou .yml."]
        except Exception as exc:
            return 0, 1, [f"Falha ao ler arquivo de importação '{source_file.name}': {exc}"]

        added = 0
        skipped = 0
        for item in raw_items:
            try:
                rule = RuleDefinition.from_dict(item, default_builtin=False)
                if not rule.source or rule.source == "Usuário local":
                    rule.source = origin_fallback
                ok, msg = self.add_or_update_custom_rule(rule, overwrite=overwrite_existing)
                if ok:
                    added += 1
                    messages.append(f"[OK] {rule.id} (Origem: {rule.source}): {msg}")
                else:
                    skipped += 1
                    messages.append(f"[IGNORADO] {rule.id}: {msg}")
            except Exception as exc:
                skipped += 1
                messages.append(f"[ERRO] Item inválido: {exc}")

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
