"""Utilitários multiplataforma para diretórios de dados locais, raízes do sistema e link PayPal."""

from __future__ import annotations

import os
import re
import string
import sys
from pathlib import Path
from typing import List
from urllib.parse import urlencode

from suiteplay import __donation_email__

APP_DIR_NAME = "SuitePlay"


def get_downloads_dir() -> Path:
    """Return the user's Downloads folder, honoring XDG user dirs on Linux."""
    home = Path.home()
    if sys.platform == "linux":
        config_home = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config")).expanduser()
        try:
            entries = (config_home / "user-dirs.dirs").read_text(encoding="utf-8").splitlines()
        except OSError:
            entries = []
        for entry in entries:
            name, separator, value = entry.partition("=")
            if separator and name.strip() == "XDG_DOWNLOAD_DIR":
                configured = value.strip().strip('"').replace("$HOME", str(home))
                path = Path(os.path.expandvars(configured)).expanduser()
                if path.is_absolute():
                    return path
    return home / "Downloads"


def resolve_downloads_file(raw_path: str, default_name: str) -> Path:
    """Place a default or relative user-selected file in Downloads."""
    destination = Path(raw_path).expanduser() if raw_path else Path(default_name)
    return destination if destination.is_absolute() else get_downloads_dir() / destination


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
    """List accessible scan roots, including mounted volumes where available."""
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
        listvolumes = getattr(os, "listvolumes", None)
        listmounts = getattr(os, "listmounts", None)
        if callable(listvolumes) and callable(listmounts):
            for volume in listvolumes():
                try:
                    mounts = listmounts(volume)
                except OSError:
                    continue
                for mount in mounts:
                    path = Path(mount)
                    try:
                        if path.is_dir():
                            roots.append(path)
                    except OSError:
                        continue
        roots = list(dict.fromkeys(roots))
        return roots or [Path.home().anchor and Path(Path.home().anchor) or Path("C:\\")]

    roots = [Path("/")]
    if sys.platform == "linux":
        try:
            mountinfo = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
        except OSError:
            mountinfo = ""
        virtual_types = {
            "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
            "mqueue", "securityfs", "pstore", "debugfs", "tracefs", "configfs",
            "fusectl", "hugetlbfs", "ramfs", "autofs", "binfmt_misc",
            "squashfs", "nsfs", "bpf", "efivarfs", "selinuxfs", "rpc_pipefs",
        }
        for line in mountinfo.splitlines():
            before, separator, after = line.partition(" - ")
            fields = before.split()
            details = after.split()
            if not separator or len(fields) < 5 or not details or details[0] in virtual_types:
                continue
            mount = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), fields[4])
            path = Path(mount)
            if path == Path("/") or any(path == blocked or blocked in path.parents for blocked in (Path("/proc"), Path("/sys"), Path("/dev"), Path("/snap"))):
                continue
            if path.is_dir():
                roots.append(path)
    elif sys.platform == "darwin":
        volumes = Path("/Volumes")
        try:
            roots.extend(path for path in volumes.iterdir() if path.is_dir() and path.is_mount())
        except OSError:
            pass
    return list(dict.fromkeys(roots))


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
