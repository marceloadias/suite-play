"""Modelos de dados independentes de interface para o núcleo heurístico do Suite Play."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 1,
            Severity.LOW: 2,
            Severity.MEDIUM: 3,
            Severity.HIGH: 4,
        }
        return order[self]


class Category(str, Enum):
    SUSPICIOUS_LINKS = "suspicious_links"
    PROMPT_INJECTION = "prompt_injection"
    CREDENTIAL_ACCESS = "credential_access"
    COMMAND_EXECUTION = "command_execution"
    OBFUSCATION = "obfuscation"
    SENSITIVE_REFS = "sensitive_refs"
    CUSTOM = "custom"
    PLUGIN = "plugin"


DEFAULT_SUPPORTED_EXTENSIONS: Set[str] = {
    ".md",
    ".markdown",
    ".mdx",
    ".txt",
    ".yaml",
    ".yml",
    ".json",
    ".jsonc",
    ".toml",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".prompt",
    ".skill",
    ".rules",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".xml",
    ".html",
    ".sh",
    ".ps1",
    ".bat",
}

DEFAULT_SKILL_FILENAMES: Set[str] = {
    "skill.md",
    "agents.md",
    "claude.md",
    "gemini.md",
    "copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "manifest.json",
    "plugin.json",
    "workflow.json",
}

DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "target",
    "vendor",
}


@dataclass
class ScanConfig:
    """Configurações seguras e auditáveis para uma sessão de varredura."""

    include_subfolders: bool = True
    ignored_dirs: Set[str] = field(default_factory=lambda: set(DEFAULT_IGNORED_DIRS))
    ignore_default_dirs: bool = True
    allowed_extensions: Set[str] = field(default_factory=lambda: set(DEFAULT_SUPPORTED_EXTENSIONS))
    scan_all_text_files: bool = False
    max_file_size_bytes: int = 2 * 1024 * 1024  # 2 MB padrão
    max_depth: int = 15  # Profundidade máxima de subpastas
    enable_python_plugins: bool = False  # SEMPRE desativado por padrão por segurança
    plugin_confirmation_token: str = ""


@dataclass
class RuleDefinition:
    """Definição declarativa de uma regra heurística ou item personalizado."""

    id: str
    name: str
    description: str
    severity: Severity
    category: Category
    guidance: str
    pattern: str = ""
    case_sensitive: bool = False
    multiline: bool = False
    enabled: bool = True
    is_builtin: bool = True
    entry_type: str = "regex"  # "regex" | "domain" | "url" | "literal"
    notes: str = ""
    added_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    source: str = "Núcleo Suite Play"
    file_extensions: Optional[List[str]] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["category"] = self.category.value
        return data

    @classmethod
    def from_dict(cls, raw: Dict[str, Any], default_builtin: bool = False) -> "RuleDefinition":
        sev_raw = str(raw.get("severity", "medium")).lower().strip()
        sev_map = {
            "info": Severity.INFO,
            "informativa": Severity.INFO,
            "low": Severity.LOW,
            "baixa": Severity.LOW,
            "medium": Severity.MEDIUM,
            "media": Severity.MEDIUM,
            "média": Severity.MEDIUM,
            "high": Severity.HIGH,
            "alta": Severity.HIGH,
        }
        cat_raw = str(raw.get("category", "custom")).lower().strip()
        try:
            category = Category(cat_raw)
        except ValueError:
            category = Category.CUSTOM

        return cls(
            id=str(raw["id"]).strip(),
            name=str(raw.get("name") or raw["id"]).strip(),
            description=str(raw.get("description") or "Regra personalizada definida pelo usuário.").strip(),
            severity=sev_map.get(sev_raw, Severity.MEDIUM),
            category=category,
            guidance=str(
                raw.get("guidance")
                or "Revise manualmente a linha indicada e confirme se o padrão faz sentido no contexto do documento."
            ).strip(),
            pattern=str(raw.get("pattern", "")).strip(),
            case_sensitive=bool(raw.get("case_sensitive", False)),
            multiline=bool(raw.get("multiline", False)),
            enabled=bool(raw.get("enabled", True)),
            is_builtin=bool(raw.get("is_builtin", default_builtin)),
            entry_type=str(raw.get("entry_type", "regex")).lower().strip(),
            notes=str(raw.get("notes", "")).strip(),
            added_at=str(
                raw.get("added_at")
                or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            ).strip(),
            source=str(raw.get("source") or "Usuário local").strip(),
            file_extensions=raw.get("file_extensions"),
        )


@dataclass
class Finding:
    """Um indício heurístico individual encontrado em um arquivo."""

    rule_id: str
    rule_name: str
    severity: Severity
    category: Category
    description: str
    guidance: str
    file_path: str
    line_number: Optional[int]
    column_number: Optional[int]
    snippet: str
    matched_text: str
    source: str = "Núcleo Suite Play"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["category"] = self.category.value
        return data


@dataclass
class FileScanResult:
    """Resultado individual da análise de um único arquivo."""

    file_path: str
    relative_path: str
    size_bytes: int
    encoding_used: str = "utf-8"
    had_decoding_warnings: bool = False
    skipped: bool = False
    skip_reason: str = ""
    error: str = ""
    findings: List[Finding] = field(default_factory=list)

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    @property
    def highest_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "relative_path": self.relative_path,
            "size_bytes": self.size_bytes,
            "encoding_used": self.encoding_used,
            "had_decoding_warnings": self.had_decoding_warnings,
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
            "error": self.error,
            "findings_count": len(self.findings),
            "highest_severity": self.highest_severity.value if self.highest_severity else None,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanReport:
    """Relatório consolidado de uma varredura completa."""

    started_at: str
    finished_at: str
    targets: List[str]
    cancelled: bool = False
    disclaimer: str = (
        "Relatório heurístico local gerado pelo Suite Play (suiteplay.app). "
        "As detecções representam indícios que requerem revisão humana, "
        "e não uma confirmação definitiva de código malicioso."
    )
    files: List[FileScanResult] = field(default_factory=list)

    @property
    def examined_files(self) -> List[FileScanResult]:
        return [f for f in self.files if not f.skipped and not f.error]

    @property
    def skipped_files(self) -> List[FileScanResult]:
        return [f for f in self.files if f.skipped or f.error]

    @property
    def files_with_alerts(self) -> List[FileScanResult]:
        return [f for f in self.examined_files if f.has_findings]

    @property
    def files_without_alerts(self) -> List[FileScanResult]:
        return [f for f in self.examined_files if not f.has_findings]

    @property
    def all_findings(self) -> List[Finding]:
        items: List[Finding] = []
        for f in self.files_with_alerts:
            items.extend(f.findings)
        return items

    def counts_by_severity(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.all_findings:
            counts[finding.severity.value] += 1
        return counts

    def counts_by_category(self) -> Dict[str, int]:
        counts = {c.value: 0 for c in Category}
        for finding in self.all_findings:
            counts[finding.category.value] += 1
        return {k: v for k, v in counts.items() if v > 0}

    def summary_dict(self) -> Dict[str, Any]:
        return {
            "total_discovered": len(self.files),
            "total_examined": len(self.examined_files),
            "total_skipped_or_error": len(self.skipped_files),
            "total_without_alerts": len(self.files_without_alerts),
            "total_with_alerts": len(self.files_with_alerts),
            "total_findings": len(self.all_findings),
            "by_severity": self.counts_by_severity(),
            "by_category": self.counts_by_category(),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "Suite Play",
            "website": "https://suiteplay.app",
            "disclaimer": self.disclaimer,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "cancelled": self.cancelled,
            "targets": self.targets,
            "summary": self.summary_dict(),
            "files_with_alerts": [f.to_dict() for f in self.files_with_alerts],
            "files_without_alerts": [
                {
                    "file_path": f.file_path,
                    "relative_path": f.relative_path,
                    "size_bytes": f.size_bytes,
                    "encoding_used": f.encoding_used,
                }
                for f in self.files_without_alerts
            ],
            "skipped_files": [
                {
                    "file_path": f.file_path,
                    "relative_path": f.relative_path,
                    "skip_reason": f.skip_reason,
                    "error": f.error,
                }
                for f in self.skipped_files
            ],
        }
