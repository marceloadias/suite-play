"""Autoauditoria de higiene, conformidade com Antivírus/SOs e auto-scan do Suite Play.

"Se vamos limpar as ameaças, nós também não podemos ser elas."

Este script verifica automaticamente:
1. Análise AST (Abstract Syntax Tree) de todo o pacote `src/suiteplay/`:
   - Proíbe imports de rede no scanner; somente `update_check.py` pode usar `urllib.request`
     para consultar versões publicadas no GitHub.
   - Proíbe execução de comandos/processos (`subprocess`, `os.system`, `os.popen`, `ctypes`, `winreg`).
   - Proíbe chamadas dinâmicas inseguras (`eval()`, `exec()`, `compile()`).
2. Auto-varredura completa (`Self-Scan`):
   - O próprio `SkillScanner` escaneia todos os arquivos de `src/suiteplay/` para comprovar
     que o código do Suite Play não contém nenhuma assinatura suspeita ou gatilho heurístico.
3. Verificação opcional com o Antivírus Nativo do Sistema Operacional:
   - Windows: Microsoft Defender (`MpCmdRun.exe -Scan -ScanType 3 -File ...`)
   - Linux / macOS: ClamAV (`clamscan`), caso instalado no ambiente.
"""

from __future__ import annotations

import ast
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Set

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src" / "suiteplay"

FORBIDDEN_IMPORTS: Set[str] = {
    "subprocess",
    "socket",
    "http",
    "http.client",
    "urllib.request",
    "requests",
    "httpx",
    "aiohttp",
    "ctypes",
    "winreg",
    "pty",
    " paramiko",
}

FORBIDDEN_CALLS: Set[str] = {
    "eval",
    "exec",
    "compile",
}

FORBIDDEN_ATTR_CALLS: Set[str] = {
    "os.system",
    "os.popen",
    "os.spawnl",
    "os.spawnle",
    "os.spawnlp",
    "os.execv",
    "os.execve",
}


def audit_python_ast(py_file: Path) -> List[str]:
    issues: List[str] = []
    source = py_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_file))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                is_update_api = py_file.name == "update_check.py" and alias.name == "urllib.request"
                if not is_update_api and (alias.name in FORBIDDEN_IMPORTS or alias.name.split(".")[0] in FORBIDDEN_IMPORTS):
                    issues.append(f"{py_file.name}:{node.lineno} -> Forbidden import: '{alias.name}'")

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            is_update_api = py_file.name == "update_check.py" and mod == "urllib.request"
            if not is_update_api and (mod in FORBIDDEN_IMPORTS or mod.split(".")[0] in FORBIDDEN_IMPORTS):
                issues.append(f"{py_file.name}:{node.lineno} -> Forbidden import: 'from {mod}'")

        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                issues.append(f"{py_file.name}:{node.lineno} -> Forbidden dynamic call: '{node.func.id}()'")
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                full_call = f"{node.func.value.id}.{node.func.attr}"
                if full_call in FORBIDDEN_ATTR_CALLS:
                    issues.append(f"{py_file.name}:{node.lineno} -> Forbidden OS call: '{full_call}()'")

    return issues


def find_windows_defender_cli() -> Path | None:
    candidates = [
        Path(r"C:\Program Files\Windows Defender\MpCmdRun.exe"),
        Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform"),
    ]
    if candidates[0].exists():
        return candidates[0]
    if candidates[1].exists():
        versions = sorted(candidates[1].glob("*/MpCmdRun.exe"), reverse=True)
        if versions:
            return versions[0]
    return None


def run_os_antivirus_check(target_dir: Path) -> int:
    os_name = platform.system().lower()
    if os_name == "windows":
        mpcmd = find_windows_defender_cli()
        if mpcmd is None:
            print("[OS AV] Microsoft Defender CLI (MpCmdRun.exe) not found; check skipped.")
            return 0
        print(f"[OS AV] Running Microsoft Defender scan on '{target_dir}'...")
        proc = subprocess.run(
            [str(mpcmd), "-Scan", "-ScanType", "3", "-File", str(target_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        print(proc.stdout.strip())
        if proc.returncode != 0:
            print("[OS AV ERROR] Microsoft Defender returned a problem:", proc.stderr.strip())
            return 1
        print("[OK OS AV] Microsoft Defender command completed without reported threats.")
        return 0

    clamscan = shutil.which("clamscan")
    if clamscan:
        print(f"[OS AV] Running ClamAV on '{target_dir}'...")
        proc = subprocess.run([clamscan, "-r", str(target_dir)], capture_output=True, text=True, check=False)
        print(proc.stdout.strip())
        return proc.returncode

    print(f"[OS AV] No supported CLI antivirus found on {os_name}; check skipped.")
    return 0


def main() -> int:
    print("=== Suite Play Scanner (suiteplay.app) - Source Safety Check ===")

    # 1. Auditoria AST
    all_ast_issues: List[str] = []
    py_files = sorted(SRC_DIR.glob("*.py"))
    for pyf in py_files:
        all_ast_issues.extend(audit_python_ast(pyf))

    if all_ast_issues:
        print("\n[AST FAILED] Forbidden constructs found in Suite Play core:")
        for item in all_ast_issues:
            print(f"  - {item}")
        return 1
    print(f"[OK AST] {len(py_files)} modules checked: no forbidden execution, shell, network, or dynamic calls.")

    # 2. Auto-varredura (Self-Scan) do próprio código-fonte
    sys.path.insert(0, str(ROOT / "src"))
    from suiteplay.scanner import SkillScanner

    scanner = SkillScanner()
    report = scanner.scan_targets([SRC_DIR])
    if report.files_with_alerts:
        print("\n[SELF-SCAN FAILED] Suite Play source triggered heuristic rules:")
        for f_res in report.files_with_alerts:
            for fn in f_res.findings:
                print(f"  - {Path(f_res.file_path).name}:{fn.line_number} [{fn.rule_id}] {fn.snippet}")
        return 1
    print(f"[OK SELF-SCAN] {len(report.examined_files)} internal files scanned: no alerts.")

    # 3. Verificação com Antivírus do Sistema Operacional (quando solicitado com --os-scan)
    if "--os-scan" in sys.argv:
        rc = run_os_antivirus_check(SRC_DIR)
        if rc != 0:
            return rc

    print("\n[COMPLETE] Source safety checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
