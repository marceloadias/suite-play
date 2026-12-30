"""Testes automatizados garantindo que o próprio Suite Play é 100% livre de construções
suspeitas, chamadas de rede/shell e autoassinaturas que causariam alertas em antivírus/SOs."""

from __future__ import annotations

from pathlib import Path

from scripts.verify_security_hygiene import SRC_DIR, audit_python_ast
from suiteplay.scanner import SkillScanner


def test_suiteplay_source_has_zero_forbidden_ast_calls() -> None:
    """Garante que nenhum arquivo em src/suiteplay importe subprocess, socket, ctypes, eval, exec, etc."""
    py_files = sorted(SRC_DIR.glob("*.py"))
    assert len(py_files) >= 8

    all_issues = []
    for pyf in py_files:
        all_issues.extend(audit_python_ast(pyf))

    assert all_issues == [], f"Encontradas construções proibidas no núcleo: {all_issues}"


def test_suiteplay_passes_self_scan_with_zero_alerts() -> None:
    """'Se vamos limpar as ameaças, nós também não podemos ser elas':
    O próprio código-fonte do Suite Play deve ter 0 alertas ao ser escaneado por si mesmo."""
    scanner = SkillScanner()
    report = scanner.scan_targets([SRC_DIR])

    assert len(report.examined_files) >= 8
    assert report.files_with_alerts == [], (
        f"O código interno do Suite Play gerou autoalerta: "
        f"{[(Path(f.file_path).name, [x.rule_id for x in f.findings]) for f in report.files_with_alerts]}"
    )
