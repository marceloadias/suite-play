"""Exemplo documentado de Plugin Python local para o Suite Play (suiteplay.app).

AVISO DE SEGURANÇA:
- Plugins Python ficam DESATIVADOS POR PADRÃO.
- Para usar um plugin, o usuário precisa copiá-lo manualmente para a pasta `plugins/`
  do diretório local de dados do Suite Play, aprovar seu hash SHA-256 via linha de comando
  e executar a varredura passando o token explícito de consentimento.

Contrato da interface:
Defina `scan_text(file_path: str, content: str) -> list[dict]`.
Nunca faça requisições de rede nem execute o conteúdo recebido em `content`.
"""

from __future__ import annotations

from typing import Any, Dict, List


def scan_text(file_path: str, content: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        if "TODO_REMOVER_CHAVE_TESTE" in line:
            findings.append(
                {
                    "rule_id": "PLG-DEMO-001",
                    "rule_name": "Marcador interno de chave de teste esquecida",
                    "severity": "low",
                    "description": "Encontrado marcador interno indicando credencial temporária de homologação.",
                    "guidance": "Remova o marcador e confirme que nenhum segredo de teste permaneceu no arquivo.",
                    "line_number": idx,
                    "snippet": line.strip()[:160],
                }
            )
    return findings
