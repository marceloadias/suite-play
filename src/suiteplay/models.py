"""Modelos de dados independentes de interface para o núcleo heurístico do Suite Play."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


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
    ".jsonl",
    ".toml",
    ".py",
    ".ipynb",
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
    ".mdc",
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

SKILL_SPECIAL_NAMES: Set[str] = {
    "skill.md",
    "agents.md",
    "claude.md",
    "gemini.md",
    "copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
}

SKILL_SPECIAL_EXTENSIONS: Set[str] = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".prompt",
    ".skill",
    ".rules",
    ".mdc",
}

FILE_GROUP_ORDER: List[Tuple[str, str]] = [
    ("skills_ai", "Skills & Regras IA (SKILL.md, AGENTS.md, .cursorrules...)"),
    (".md", "Documentos Markdown (.md)"),
    (".txt", "Instruction Text (.txt)"),
    (".yaml/.yml", "Configuration (.yaml / .yml)"),
    (".json", "Estruturados (.json)"),
    (".py", "Python Code (.py)"),
    (".js/.ts", "JS / TS Code (.js / .ts)"),
    ("outros", "Scripts e Outros (.sh, .ps1, .xml...)"),
]


def classify_file_group(path_or_name: Path | str) -> str:
    """Classifica um arquivo encontrado no SO para a tabela fixa de inventário."""
    p = Path(path_or_name)
    name_low = p.name.lower()
    ext_low = p.suffix.lower()

    if name_low in SKILL_SPECIAL_NAMES or ext_low in SKILL_SPECIAL_EXTENSIONS or name_low in SKILL_SPECIAL_EXTENSIONS:
        return "skills_ai"
    if ext_low in {".md", ".markdown", ".mdx"}:
        return ".md"
    if ext_low == ".txt":
        return ".txt"
    if ext_low in {".yaml", ".yml", ".toml"}:
        return ".yaml/.yml"
    if ext_low in {".json", ".jsonc", ".jsonl"}:
        return ".json"
    if ext_low in {".py", ".ipynb"}:
        return ".py"
    if ext_low in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
        return ".js/.ts"
    return "outros"


@dataclass
class GroupStats:
    """Contadores leves em memória O(1) para a Tabela Fixa da Etapa 1 e Etapa 2."""

    key: str
    label: str
    found: int = 0
    scanned: int = 0
    clean: int = 0
    alerted: int = 0
    injections: int = 0
    infections: int = 0


def create_empty_group_stats() -> Dict[str, GroupStats]:
    return {key: GroupStats(key=key, label=label) for key, label in FILE_GROUP_ORDER}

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

# Pseudo-sistemas de arquivos do kernel e pastas internas protegidas do SO ignoradas
# durante varredura do sistema inteiro para evitar loops ou travamento em devices (/dev, /proc)
SYSTEM_PROTECTED_OR_VIRTUAL_DIRS: Set[str] = {
    "proc",
    "sys",
    "dev",
    "run",
    "snap",
    "$recycle.bin",
    "system volume information",
    "winsxs",
    "recovery",
    "geladeira",
}


@dataclass
class ScanConfig:
    """Configurações seguras e auditáveis para uma sessão de varredura.

    Por padrão `max_file_size_bytes = 0` (ILIMITADO): analisa 100% de todas as linhas
    de todos os arquivos .MD, skills e códigos de IA independente do tamanho.
    """

    include_subfolders: bool = True
    ignored_dirs: Set[str] = field(default_factory=lambda: set(DEFAULT_IGNORED_DIRS))
    ignore_default_dirs: bool = True
    allowed_extensions: Set[str] = field(default_factory=lambda: set(DEFAULT_SUPPORTED_EXTENSIONS))
    scan_all_text_files: bool = False
    max_file_size_bytes: int = 0  # 0 = Sem limite (lê o arquivo inteiro em streaming)
    max_depth: int = 25
    full_system_mode: bool = False
    separate_device_roots: Set[str] = field(default_factory=set)
    auto_freeze_suspicious: bool = False  # O núcleo isolado não altera arquivos sem opção explícita da interface
    scan_prompt_injection: bool = True
    compact_clean_limit: int = 5000  # Limita retenção em RAM de arquivos limpos em varreduras gigantes do SO
    enable_python_plugins: bool = False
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
    source: str = "Suite Play Core"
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
            description=str(raw.get("description") or "User defined custom rule.").strip(),
            severity=sev_map.get(sev_raw, Severity.MEDIUM),
            category=category,
            guidance=str(
                raw.get("guidance")
                or "Review the indicated line and confirm whether the pattern is meaningful in context."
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
            source=str(raw.get("source") or "Local user").strip(),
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
    source: str = "Suite Play Core"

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
    is_frozen: bool = False
    freeze_id: str = ""
    freeze_message: str = ""
    findings: List[Finding] = field(default_factory=list)

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    @property
    def injection_count(self) -> int:
        """Total de indícios de Prompt Injection encontrados no arquivo."""
        return sum(1 for f in self.findings if f.category == Category.PROMPT_INJECTION)

    @property
    def infection_count(self) -> int:
        """Indícios técnicos não ligados a links; não equivalem a infecção confirmada."""
        return sum(
            1 for f in self.findings
            if f.category in {Category.CREDENTIAL_ACCESS, Category.COMMAND_EXECUTION, Category.OBFUSCATION}
        )

    @property
    def freeze_recommended(self) -> bool:
        """Só congela automaticamente sinais distintos em linhas distintas, fora de exemplos explícitos."""
        actionable = {
            Category.PROMPT_INJECTION, Category.CREDENTIAL_ACCESS,
            Category.COMMAND_EXECUTION, Category.OBFUSCATION,
        }
        signals = [
            finding for finding in self.findings
            if finding.category in actionable
            and finding.line_number is not None
            and not finding.snippet.lower().lstrip().startswith(
                ("exemplo:", "example:", "por exemplo", "for example", "e.g.")
            )
        ]
        return (
            len({finding.rule_id for finding in signals}) >= 2
            and len({finding.line_number for finding in signals}) >= 2
            and any(finding.severity == Severity.HIGH for finding in signals)
        )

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
            "is_frozen": self.is_frozen,
            "freeze_recommended": self.freeze_recommended,
            "freeze_id": self.freeze_id,
            "freeze_message": self.freeze_message,
            "findings_count": len(self.findings),
            "injection_count": self.injection_count,
            "infection_count": self.infection_count,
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
        "Local heuristic report generated by Suite Play (suiteplay.app). "
        "Findings are indicators that require human review, "
        "not definitive proof of malicious code."
    )
    files: List[FileScanResult] = field(default_factory=list)
    group_stats: Dict[str, GroupStats] = field(default_factory=create_empty_group_stats)
    omitted_clean_files_count: int = 0

    @property
    def examined_files(self) -> List[FileScanResult]:
        return [f for f in self.files if not f.skipped and not f.error]

    @property
    def total_examined_count(self) -> int:
        return len(self.examined_files) + self.omitted_clean_files_count

    @property
    def total_clean_count(self) -> int:
        return len(self.files_without_alerts) + self.omitted_clean_files_count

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
            "total_discovered": len(self.files) + self.omitted_clean_files_count,
            "total_examined": self.total_examined_count,
            "total_skipped_or_error": len(self.skipped_files),
            "total_without_alerts": self.total_clean_count,
            "total_with_alerts": len(self.files_with_alerts),
            "total_findings": len(self.all_findings),
            "by_severity": self.counts_by_severity(),
            "by_category": self.counts_by_category(),
            "by_file_group": {
                k: asdict(v) for k, v in self.group_stats.items() if v.found > 0
            },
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
