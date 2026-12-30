"""Small localization catalog with American English (en-US) as the default."""

from __future__ import annotations

from typing import Dict

MESSAGES: Dict[str, Dict[str, str]] = {
    "en-US": {
        "app.title": "Suite Play",
        "app.subtitle": "Local security scanner for skills and text files",
        "app.disclaimer": (
            "HEURISTIC NOTICE: Every detection is an indicator requiring human review, "
            "not a definitive confirmation of malicious infection."
        ),
        "app.footer_credit": "Independent project by Marcelo Augusto Dias.",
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

_CURRENT_LOCALE = "en-US"


def set_locale(locale: str) -> None:
    """Set the active language when supported; use en-US as fallback."""
    global _CURRENT_LOCALE
    if locale in MESSAGES:
        _CURRENT_LOCALE = locale


def get_locale() -> str:
    return _CURRENT_LOCALE


def t(key: str, locale: str | None = None) -> str:
    """Translate a key using en-US as the safe fallback."""
    lang = locale or _CURRENT_LOCALE
    catalog = MESSAGES.get(lang, MESSAGES["en-US"])
    return catalog.get(key, MESSAGES["en-US"].get(key, key))
