"""Utilitários multiplataforma para diretórios de dados locais, raízes do sistema e link PayPal."""

from __future__ import annotations

import os
import string
import sys
from pathlib import Path
from typing import List
from urllib.parse import urlencode

from suiteplay import __donation_email__

APP_DIR_NAME = "SuitePlay"


def get_user_data_dir(custom_dir: Path | None = None) -> Path:
    """Retorna o diretório apropriado de dados do usuário conforme o sistema operacional.

    - Windows: %APPDATA%\\SuitePlay
    - macOS: ~/Library/Application Support/SuitePlay
    - Linux / outros POSIX: $XDG_DATA_HOME/SuitePlay ou ~/.local/share/SuitePlay
    """
    if custom_dir is not None:
        custom_dir.mkdir(parents=True, exist_ok=True)
        return custom_dir

    env_override = os.environ.get("SUITEPLAY_DATA_DIR")
    if env_override:
        path = Path(env_override).expanduser().resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path

    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        base = Path(xdg) if xdg else Path.home() / ".local" / "share"

    target = base / APP_DIR_NAME
    target.mkdir(parents=True, exist_ok=True)
    return target


def get_system_scan_roots() -> List[Path]:
    """Descobre todas as raízes/unidades locais do sistema operacional de forma segura
    (sem usar ctypes/winreg/subprocess, mantendo 100% de conformidade com antivírus).

    - Windows: Todas as unidades montadas acessíveis (ex.: C:\\, D:\\).
    - Linux / macOS: Raiz '/' (o scanner ignora automaticamente pseudo-filesystems como /proc, /sys, /dev).
    """
    if sys.platform == "win32":
        roots: List[Path] = []
        listdrives = getattr(os, "listdrives", None)
        if callable(listdrives):
            for drv in listdrives():
                p = Path(drv)
                try:
                    if p.exists():
                        roots.append(p)
                except OSError:
                    continue
        else:
            for letter in string.ascii_uppercase:
                p = Path(f"{letter}:\\")
                try:
                    if p.exists():
                        roots.append(p)
                except OSError:
                    continue
        return roots or [Path.home().anchor and Path(Path.home().anchor) or Path("C:\\")]

    return [Path("/")]


def build_paypal_donation_url(
    override_url: str | None = None,
    email: str = __donation_email__,
    item_name: str = "Apoio ao projeto open source Suite Play (suiteplay.app)",
    currency_code: str = "BRL",
) -> str:
    """Retorna o link oficial do PayPal Standard Donations a partir do e-mail informado
    ou utiliza uma URL oficial configurada explicitamente pelo autor em settings.json.

    Nunca coleta, solicita nem armazena dados de pagamento localmente.
    """
    if override_url and override_url.strip():
        return override_url.strip()

    params = {
        "cmd": "_donations",
        "business": email,
        "item_name": item_name,
        "currency_code": currency_code,
    }
    return f"https://www.paypal.com/cgi-bin/webscr?{urlencode(params)}"
