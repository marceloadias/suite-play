"""Exportação local de relatórios em JSON e CSV do Suite Play.

Por privacidade e segurança:
- Não inclui o conteúdo completo dos arquivos analisados por padrão (apenas linha e trecho curto relevante).
- Nunca transmite relatórios pela rede.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Tuple

from suiteplay.models import ScanReport


def export_report_json(
    report: ScanReport,
    destination: Path,
    overwrite: bool = True,
) -> Tuple[bool, str]:
    if destination.exists() and not overwrite:
        return False, f"File '{destination}' already exists."

    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = report.to_dict()
    destination.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return True, f"JSON report exported to '{destination}'."


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_csv_cell(value: object) -> object:
    """Previne OWASP CSV Formula / DDE Injection quando o relatório é aberto no Excel ou Calc."""
    if isinstance(value, str) and value.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{value}"
    return value


def export_report_csv(
    report: ScanReport,
    destination: Path,
    overwrite: bool = True,
    include_clean_files: bool = True,
) -> Tuple[bool, str]:
    if destination.exists() and not overwrite:
        return False, f"File '{destination}' already exists."

    destination.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "file_status",
        "freezer_status",
        "freeze_id",
        "file_path",
        "alerts_in_file",
        "injection_count",
        "infection_count",
        "rule_id",
        "rule_name",
        "severity",
        "category",
        "line",
        "column",
        "snippet",
        "detection_reason",
        "review_guidance",
        "rule_source",
    ]

    with destination.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()

        for file_res in report.files_with_alerts:
            freeze_status = "FROZEN" if file_res.is_frozen else "ALERT_NOT_MOVED"
            for finding in file_res.findings:
                row = {
                    "file_status": "WITH_ALERTS",
                    "freezer_status": freeze_status,
                    "freeze_id": _sanitize_csv_cell(file_res.freeze_id),
                    "file_path": _sanitize_csv_cell(file_res.file_path),
                    "alerts_in_file": len(file_res.findings),
                    "injection_count": file_res.injection_count,
                    "infection_count": file_res.infection_count,
                    "rule_id": _sanitize_csv_cell(finding.rule_id),
                    "rule_name": _sanitize_csv_cell(finding.rule_name),
                    "severity": finding.severity.value,
                    "category": finding.category.value,
                    "line": finding.line_number or "",
                    "column": finding.column_number or "",
                    "snippet": _sanitize_csv_cell(finding.snippet),
                    "detection_reason": _sanitize_csv_cell(finding.description),
                    "review_guidance": _sanitize_csv_cell(finding.guidance),
                    "rule_source": _sanitize_csv_cell(finding.source),
                }
                writer.writerow(row)

        if include_clean_files:
            for file_res in report.files_without_alerts:
                writer.writerow(
                    {
                        "file_status": "NO_ALERTS",
                        "freezer_status": "CLEAN",
                        "freeze_id": "",
                        "file_path": _sanitize_csv_cell(file_res.file_path),
                        "alerts_in_file": 0,
                        "injection_count": 0,
                        "infection_count": 0,
                        "rule_id": "",
                        "rule_name": "",
                        "severity": "",
                        "category": "",
                        "line": "",
                        "column": "",
                        "snippet": "",
                        "detection_reason": "No heuristic indicators detected by active rules.",
                        "review_guidance": "",
                        "rule_source": "",
                    }
                )

    return True, f"CSV report exported to '{destination}'."


def export_infected_summary_table(
    report: ScanReport,
    destination: Path,
    overwrite: bool = True,
) -> Tuple[bool, str]:
    """Salva/baixa especificamente a Tabela Final de Itens Suspeitos / Infectados / Congelados."""
    if destination.exists() and not overwrite:
        return False, f"File '{destination}' already exists."

    destination.parent.mkdir(parents=True, exist_ok=True)
    suffix = destination.suffix.lower()
    if suffix not in {".csv", ".json", ".md", ".txt"}:
        return False, "Unsupported table format; use .csv, .json, .md, or .txt."
    fieldnames = [
        "freezer_status",
        "freeze_id",
        "original_file",
        "injection_count",
        "infection_count",
        "total_alerts",
        "max_severity",
        "triggered_rules",
        "system_notice",
    ]

    rows = []
    for f_res in report.files_with_alerts:
        rows.append({
            "freezer_status": "FROZEN" if f_res.is_frozen else "ALERT",
            "freeze_id": f_res.freeze_id or "-",
            "original_file": f_res.file_path,
            "injection_count": f_res.injection_count,
            "infection_count": f_res.infection_count,
            "total_alerts": len(f_res.findings),
            "max_severity": f_res.highest_severity.value if f_res.highest_severity else "",
            "triggered_rules": ", ".join(sorted({fn.rule_id for fn in f_res.findings})),
            "system_notice": f_res.freeze_message or "Heuristic indicator for human review.",
        })
    if suffix == ".json":
        destination.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
        return True, f"Table saved to '{destination}'."
    if suffix in {".md", ".txt"}:
        def clean(value: object) -> str:
            return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
        lines = ["| " + " | ".join(fieldnames) + " |", "| " + " | ".join("---" for _ in fieldnames) + " |"]
        lines.extend("| " + " | ".join(clean(row[key]) for key in fieldnames) + " |" for row in rows)
        destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return True, f"Table saved to '{destination}'."
    with destination.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: _sanitize_csv_cell(value) for key, value in row.items()})

    return True, f"Findings and frozen items table saved to '{destination}'."
