"""Sistema simples de internacionalização (i18n) com Português (pt-BR) como idioma padrão.

Estruturado para permitir adição futura de outros idiomas (ex.: en-US, es-ES) via dicionários JSON.
"""

from __future__ import annotations

from typing import Dict

MESSAGES: Dict[str, Dict[str, str]] = {
    "pt-BR": {
        "app.title": "Suite Play",
        "app.subtitle": "Suíte de proteção para skills, IAs e .MD (Scanner Heurístico 100% Local e Sem IA)",
        "app.disclaimer": (
            "AVISO HEURÍSTICO: Cada detecção abaixo é um INDÍCIO técnico que requer revisão humana. "
            "A presença de um alerta não confirma infecção maliciosa, nem a ausência garante segurança absoluta."
        ),
        "app.footer_credit": "Projeto independente brasileiro, criado por Marcelo Augusto Dias.",
        "severity.info": "Informativa",
        "severity.low": "Baixa",
        "severity.medium": "Média",
        "severity.high": "Alta",
        "category.suspicious_links": "Links e Domínios Suspeitos",
        "category.prompt_injection": "Prompt Injection e Autoridade",
        "category.credential_access": "Credenciais, Chaves e Segredos",
        "category.command_execution": "Download, Execução e Transmissão",
        "category.obfuscation": "Conteúdo Escondido ou Ofuscado",
        "category.sensitive_refs": "Ferramentas e Caminhos Sensíveis",
        "category.custom": "Regra / Lista Personalizada",
        "category.plugin": "Plugin Local (Ativado pelo Usuário)",
        "scan.starting": "Iniciando varredura heurística local...",
        "scan.cancelled": "Varredura cancelada pelo usuário.",
        "scan.completed": "Varredura concluída com sucesso.",
    },
    "en-US": {
        "app.title": "Suite Play",
        "app.subtitle": "Protection suite for skills, AIs, and .MD files (100% Offline Heuristic Scanner, No AI)",
        "app.disclaimer": (
            "HEURISTIC NOTICE: Every detection is an indicator requiring human review, "
            "not a definitive confirmation of malicious infection."
        ),
        "app.footer_credit": "Projeto independente brasileiro, criado por Marcelo Augusto Dias.",
        "severity.info": "Info",
        "severity.low": "Low",
        "severity.medium": "Medium",
        "severity.high": "High",
        "category.suspicious_links": "Suspicious Links & Domains",
        "category.prompt_injection": "Prompt Injection & Authority",
        "category.credential_access": "Credentials, Keys & Secrets",
        "category.command_execution": "Download, Execution & Exfiltration",
        "category.obfuscation": "Hidden or Obfuscated Content",
        "category.sensitive_refs": "Sensitive Tools & Paths",
        "category.custom": "Custom Rule / Watchlist",
        "category.plugin": "Local Plugin (User Enabled)",
        "scan.starting": "Starting local heuristic scan...",
        "scan.cancelled": "Scan cancelled by user.",
        "scan.completed": "Scan completed.",
    },
}

_CURRENT_LOCALE = "pt-BR"


def set_locale(locale: str) -> None:
    """Altera o idioma ativo caso exista suporte; mantém pt-BR como fallback."""
    global _CURRENT_LOCALE
    if locale in MESSAGES:
        _CURRENT_LOCALE = locale


def get_locale() -> str:
    return _CURRENT_LOCALE


def t(key: str, locale: str | None = None) -> str:
    """Traduz uma chave para o idioma atual com fallback seguro para pt-BR."""
    lang = locale or _CURRENT_LOCALE
    catalog = MESSAGES.get(lang, MESSAGES["pt-BR"])
    return catalog.get(key, MESSAGES["pt-BR"].get(key, key))
