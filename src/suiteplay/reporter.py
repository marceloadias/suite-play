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
        "caminho_arquivo",
        "alertas_no_arquivo",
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
            for finding in file_res.findings:
                writer.writerow(
                    {
                        "status_arquivo": "COM_ALERTA",
                        "caminho_arquivo": file_res.file_path,
                        "alertas_no_arquivo": len(file_res.findings),
                        "codigo_regra": finding.rule_id,
                        "nome_regra": finding.rule_name,
                        "severidade": finding.severity.value,
                        "categoria": finding.category.value,
                        "linha": finding.line_number or "",
                        "coluna": finding.column_number or "",
                        "trecho": finding.snippet,
                        "motivo_deteccao": finding.description,
                        "orientacao_revisao": finding.guidance,
                        "origem_regra": finding.source,
                    }
                )

        if include_clean_files:
            for file_res in report.files_without_alerts:
                writer.writerow(
                    {
                        "status_arquivo": "SEM_ALERTA",
                        "caminho_arquivo": file_res.file_path,
                        "alertas_no_arquivo": 0,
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
