"""Script de empacotamento limpo (AV-Safe Build) do Suite Play (suiteplay.app)
para Windows, Linux e macOS.

REGRAS ANTI-FALSO-POSITIVO APLICADAS NESTE BUILD:
1. PROIBIDO usar UPX (`--noupx` obrigatório): compressores de executáveis como UPX
   são a maior causa de bloqueio heurístico (Win32/Wacatac, Trojan.Packer) em antivírus.
2. MODO `--onedir` POR PADRÃO (em vez de `--onefile`): binários `--onefile` descompactam
   DLLs e interpretadores dentro da pasta temporária (%TEMP% / /tmp) e os executam de lá,
   comportamento idêntico ao de droppers/malwares. O modo `--onedir` mantém todos os
   arquivos transparentes, estáticos e assináveis individualmente pelo SO.
3. METADADOS PE COMPLETOS NO WINDOWS (`windows_version_info.txt`): identifica claramente
   autor, produto, licença MIT e versão para o Microsoft Defender / SmartScreen.
4. EXCLUSÃO DE MÓDULOS DE REDE/TKINTER DESNECESSÁRIOS: reduz superfície binária.

Uso:
    python scripts/build_release.py
"""

from __future__ import annotations

import importlib.util
import hashlib
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "src" / "suiteplay" / "__main__.py"
VERSION_FILE = ROOT / "scripts" / "windows_version_info.txt"


def main() -> int:
    # 1. Executa autoauditoria de higiene antes de empacotar
    hygiene_script = ROOT / "scripts" / "verify_security_hygiene.py"
    if hygiene_script.exists():
        print("[1/2] Executando autoauditoria de higiene e segurança do código-fonte...")
        chk = subprocess.run([sys.executable, str(hygiene_script)], cwd=str(ROOT), check=False)
        if chk.returncode != 0:
            print("Build abortado: falha na verificação de higiene de segurança.")
            return chk.returncode

    if importlib.util.find_spec("PyInstaller") is None:
        print("PyInstaller não encontrado no ambiente atual.")
        print("Instale no Python usado neste comando com: python -m pip install -e '.[dev]'")
        return 1

    os_name = platform.system().lower()
    arch = platform.machine().lower()
    bundle_name = f"suiteplay-{os_name}-{arch}"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",       # AV-Safe: não extrai DLLs ocultas em %TEMP% em tempo de execução
        "--noupx",        # AV-Safe: jamais comprimir cabeçalhos PE/ELF/Mach-O com UPX
        "--console",
        "--name",
        bundle_name,
        "--specpath",
        str(ROOT / "build"),
        "--paths",
        str(ROOT / "src"),
        "--exclude-module",
        "tkinter",
        "--exclude-module",
        "unittest",
        "--collect-all",
        "textual",
        "--collect-all",
        "rich",
    ]

    if os_name == "windows" and VERSION_FILE.exists():
        cmd.extend(["--version-file", str(VERSION_FILE)])

    if os_name == "darwin":
        cmd.extend(["--osx-bundle-identifier", "app.suiteplay.cli"])

    cmd.append(str(ENTRY))

    print("\n[2/2] Executando build limpo (--onedir --noupx) com PyInstaller:")
    print(" ".join(cmd))
    result = subprocess.run(cmd, cwd=str(ROOT), check=False)
    if result.returncode == 0:
        bundle_dir = ROOT / "dist" / bundle_name
        for name in ("LICENSE", "README.md"):
            shutil.copy2(ROOT / name, bundle_dir / name)
        archive_format = "zip" if os_name == "windows" else "gztar"
        archive = Path(shutil.make_archive(
            str(ROOT / "dist" / bundle_name), archive_format,
            root_dir=ROOT / "dist", base_dir=bundle_name,
        ))
        digest = hashlib.sha256()
        with archive.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        (ROOT / "dist" / "SHA256SUMS.txt").write_text(
            f"{digest.hexdigest()}  {archive.name}\n", encoding="utf-8"
        )
        print(f"\nBuild limpo concluído: {archive}")
        print(f"SHA-256: {digest.hexdigest()}")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
