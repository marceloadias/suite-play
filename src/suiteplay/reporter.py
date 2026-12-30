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
        return False, f"O arquivo '{destination}' já existe."

    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = report.to_dict()
    destination.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return True, f"Relatório JSON exportado com sucesso em '{destination}'."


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
        return False, f"O arquivo '{destination}' já existe."

    destination.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "status_arquivo",
        "status_geladeira",
        "id_congelamento",
        "caminho_arquivo",
        "alertas_no_arquivo",
        "injection_count",
        "infection_count",
        "codigo_regra",
        "nome_regra",
        "severidade",
        "categoria",
        "linha",
        "coluna",
        "trecho",
        "motivo_deteccao",
        "orientacao_revisao",
        "origem_regra",
    ]

    with destination.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()

        for file_res in report.files_with_alerts:
            freeze_status = "CONGELADO" if file_res.is_frozen else "ALERTA_NAO_MOVIDO"
            for finding in file_res.findings:
                row = {
                    "status_arquivo": "COM_ALERTA",
                    "status_geladeira": freeze_status,
                    "id_congelamento": _sanitize_csv_cell(file_res.freeze_id),
                    "caminho_arquivo": _sanitize_csv_cell(file_res.file_path),
                    "alertas_no_arquivo": len(file_res.findings),
                    "injection_count": file_res.injection_count,
                    "infection_count": file_res.infection_count,
                    "codigo_regra": _sanitize_csv_cell(finding.rule_id),
                    "nome_regra": _sanitize_csv_cell(finding.rule_name),
                    "severidade": finding.severity.value,
                    "categoria": finding.category.value,
                    "linha": finding.line_number or "",
                    "coluna": finding.column_number or "",
                    "trecho": _sanitize_csv_cell(finding.snippet),
                    "motivo_deteccao": _sanitize_csv_cell(finding.description),
                    "orientacao_revisao": _sanitize_csv_cell(finding.guidance),
                    "origem_regra": _sanitize_csv_cell(finding.source),
                }
                writer.writerow(row)

        if include_clean_files:
            for file_res in report.files_without_alerts:
                writer.writerow(
                    {
                        "status_arquivo": "SEM_ALERTA",
                        "status_geladeira": "LIMPO",
                        "id_congelamento": "",
                        "caminho_arquivo": _sanitize_csv_cell(file_res.file_path),
                        "alertas_no_arquivo": 0,
                        "injection_count": 0,
                        "infection_count": 0,
                        "codigo_regra": "",
                        "nome_regra": "",
                        "severidade": "",
                        "categoria": "",
                        "linha": "",
                        "coluna": "",
                        "trecho": "",
                        "motivo_deteccao": "Nenhum indício heurístico detectado pelas regras ativas.",
                        "orientacao_revisao": "",
                        "origem_regra": "",
                    }
                )

    return True, f"Relatório CSV exportado com sucesso em '{destination}'."


def export_infected_summary_table(
    report: ScanReport,
    destination: Path,
    overwrite: bool = True,
) -> Tuple[bool, str]:
    """Salva/baixa especificamente a Tabela Final de Itens Suspeitos / Infectados / Congelados."""
    if destination.exists() and not overwrite:
        return False, f"O arquivo '{destination}' já existe."

    destination.parent.mkdir(parents=True, exist_ok=True)
    suffix = destination.suffix.lower()
    if suffix not in {".csv", ".json", ".md", ".txt"}:
        return False, "Formato da tabela não suportado; use .csv, .json, .md ou .txt."
    fieldnames = [
        "status_geladeira",
        "id_geladeira",
        "arquivo_encontrado",
        "injection_count",
        "infection_count",
        "total_alertas",
        "severidade_maxima",
        "regras_acionadas",
        "aviso_sistema",
    ]

    rows = []
    for f_res in report.files_with_alerts:
        rows.append({
            "status_geladeira": "CONGELADO" if f_res.is_frozen else "ALERTA",
            "id_geladeira": f_res.freeze_id or "-",
            "arquivo_encontrado": f_res.file_path,
            "injection_count": f_res.injection_count,
            "infection_count": f_res.infection_count,
            "total_alertas": len(f_res.findings),
            "severidade_maxima": f_res.highest_severity.value if f_res.highest_severity else "",
            "regras_acionadas": ", ".join(sorted({fn.rule_id for fn in f_res.findings})),
            "aviso_sistema": f_res.freeze_message or "Indício heurístico para revisão humana.",
        })
    if suffix == ".json":
        destination.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
        return True, f"Tabela salva em '{destination}'."
    if suffix in {".md", ".txt"}:
        def clean(value: object) -> str:
            return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
        lines = ["| " + " | ".join(fieldnames) + " |", "| " + " | ".join("---" for _ in fieldnames) + " |"]
        lines.extend("| " + " | ".join(clean(row[key]) for key in fieldnames) + " |" for row in rows)
        destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return True, f"Tabela salva em '{destination}'."
    with destination.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: _sanitize_csv_cell(value) for key, value in row.items()})

    return True, f"Tabela de itens encontrados/congelados salva em '{destination}'."
