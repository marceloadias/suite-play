"""Geladeira de Itens Congelados (FreezerVault) do Suite Play (suiteplay.app).

Quando o scanner identifica um arquivo suspeito ou com indício de mau uso:
1. Copia o arquivo para o cofre local isolado (`geladeira/`) com extensão
   inerte `.frozen`, valida SHA-256, registra o índice e então remove o original.
2. Registra metadados completos (caminho original, data/hora, hash SHA-256, regras acionadas e motivo)
   em `freezer_index.json` para que nada seja perdido e o usuário possa revisar ou DESCONGELAR
   (restaurar ao local original) caso conclua que era um falso positivo.
3. Proteção Vital do SO (Never-Freeze Guard): nunca move arquivos vitais do próprio sistema
   operacional (Windows, Program Files, /usr, /etc, /System, site-packages ou a própria suíte).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from suiteplay.paths import get_user_data_dir


@dataclass
class FrozenEntry:
    """Registro auditável de um item armazenado na Geladeira de Vírus/Ameaças Congeladas."""

    freeze_id: str
    original_path: str
    frozen_filename: str
    frozen_at: str
    sha256: str
    size_bytes: int
    injection_count: int
    infection_count: int
    original_mode: int = 0
    rules_triggered: List[str] = field(default_factory=list)
    reason: str = "Item congelado preventivamente: identificado indício de mau uso."
    status: str = "CONGELADO"  # "CONGELADO" | "DESCONGELADO"

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: Dict[str, object]) -> "FrozenEntry":
        return cls(
            freeze_id=str(raw.get("freeze_id", "")),
            original_path=str(raw.get("original_path", "")),
            frozen_filename=str(raw.get("frozen_filename", "")),
            frozen_at=str(raw.get("frozen_at", "")),
            sha256=str(raw.get("sha256", "")),
            size_bytes=int(raw.get("size_bytes", 0)),  # type: ignore[arg-type]
            injection_count=int(raw.get("injection_count", 0)),  # type: ignore[arg-type]
            infection_count=int(raw.get("infection_count", 0)),  # type: ignore[arg-type]
            original_mode=int(raw.get("original_mode", 0)),
            rules_triggered=[str(x) for x in (raw.get("rules_triggered") or [])],  # type: ignore[union-attr]
            reason=str(
                raw.get("reason", "Item congelado preventivamente: identificado indício de mau uso.")
            ),
            status=str(raw.get("status", "CONGELADO")),
        )


class FreezerVault:
    """Gerencia a Geladeira local de arquivos suspeitos congelados."""

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        extra_protected_roots: Optional[List[Path]] = None,
    ) -> None:
        self.data_dir = get_user_data_dir(data_dir)
        self.freezer_dir = self.data_dir / "geladeira"
        self.index_file = self.freezer_dir / "freezer_index.json"
        self.freezer_dir.mkdir(parents=True, exist_ok=True)
        self._suiteplay_package_root = Path(__file__).resolve().parent.parent
        self._extra_protected = [p.resolve() for p in (extra_protected_roots or []) if p.exists()]
        self._ensure_index()

    def _ensure_index(self) -> None:
        if not self.index_file.exists():
            payload = {
                "schema_version": 1,
                "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "items": [],
            }
            self.index_file.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

    def load_entries(self, only_frozen: bool = False, strict: bool = False) -> List[FrozenEntry]:
        try:
            data = json.loads(self.index_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("items"), list):
                raise ValueError("Formato inválido do índice da Geladeira")
            raw_list = data["items"]
            entries = [FrozenEntry.from_dict(item) for item in raw_list if isinstance(item, dict)]
            if only_frozen:
                return [e for e in entries if e.status == "CONGELADO"]
            return entries
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            if strict:
                raise
            return []

    def _save_entries(self, entries: List[FrozenEntry]) -> None:
        payload = {
            "schema_version": 1,
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "items": [e.to_dict() for e in entries],
        }
        temporary = self.index_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(temporary, self.index_file)

    @staticmethod
    def _compute_sha256(file_path: Path) -> str:
        digest = hashlib.sha256()
        with file_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def is_os_or_self_protected(self, target_path: Path) -> Tuple[bool, str]:
        """Impede que arquivos internos do próprio sistema operacional, interpretadores Python
        ou do próprio Suite Play sejam movidos durante varreduras amplas."""
        try:
            resolved = target_path.resolve()
        except OSError:
            return True, "Caminho inacessível"

        res_str_low = str(resolved).lower()

        # 1. Nunca congelar arquivos que já estão dentro da própria pasta de dados/geladeira ou do código do Suite Play
        own_roots = [self.data_dir.resolve(), self._suiteplay_package_root]
        project_root = self._suiteplay_package_root.parent
        if (project_root / "pyproject.toml").exists():
            own_roots.append(project_root)
        for own_root in (*own_roots, Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve()):
            try:
                resolved.relative_to(own_root)
                return True, "Arquivo interno protegido do Suite Play"
            except ValueError:
                pass

        for ext_root in self._extra_protected:
            try:
                resolved.relative_to(ext_root)
                return True, "Diretório protegido"
            except ValueError:
                pass

        # 2. Nunca congelar bibliotecas de site-packages do Python
        if "site-packages" in res_str_low or "dist-packages" in res_str_low:
            return True, "Biblioteca instalada do ambiente Python (protegida)"

        # 3. Diretórios vitais de cada sistema operacional
        if sys.platform == "win32":
            win_roots = [
                os.environ.get("SystemRoot", r"C:\Windows"),
                os.environ.get("ProgramFiles", r"C:\Program Files"),
                os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                os.environ.get("ProgramData", r"C:\ProgramData"),
            ]
            for wr in win_roots:
                if wr and res_str_low.startswith(wr.lower().rstrip("\\/") + "\\"):
                    return True, "Arquivo em pasta protegida do Windows"
        elif sys.platform == "darwin":
            for mac_prefix in ("/system/", "/library/", "/usr/", "/bin/", "/sbin/", "/applications/", "/private/", "/opt/"):
                if res_str_low.startswith(mac_prefix):
                    return True, "Arquivo em pasta protegida do macOS"
        else:
            for lin_prefix in ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/", "/boot/", "/opt/", "/var/"):
                if res_str_low.startswith(lin_prefix):
                    return True, "Arquivo em pasta protegida do Linux"

        return False, ""

    def freeze_file(
        self,
        target_path: Path,
        injection_count: int,
        infection_count: int,
        rules_triggered: List[str],
    ) -> Tuple[bool, str, Optional[FrozenEntry]]:
        """Congela um arquivo suspeito com cópia verificada antes de remover o original."""
        if target_path.is_symlink():
            return False, "Link simbólico não movido por segurança.", None
        if not target_path.exists() or not target_path.is_file():
            return False, "Arquivo já não está presente no caminho original.", None

        is_prot, prot_reason = self.is_os_or_self_protected(target_path)
        if is_prot:
            return False, f"Mantido no local ({prot_reason} — alerta registrado sem mover).", None

        try:
            resolved = target_path.resolve()
            original_stat = resolved.stat()
            if original_stat.st_nlink > 1:
                return False, "Arquivo com múltiplos links físicos não movido por segurança.", None
            size_bytes = original_stat.st_size
            sha256 = self._compute_sha256(resolved)
        except OSError as exc:
            return False, f"Não foi possível preparar congelamento ({exc}).", None

        freeze_id = f"FRZ-{uuid.uuid4().hex.upper()}"
        safe_base = "".join(c if (c.isalnum() or c in "._-") else "_" for c in resolved.name)[:60]
        frozen_filename = f"{freeze_id}__{safe_base}.frozen"
        dest_path = self.freezer_dir / frozen_filename

        try:
            with resolved.open("rb") as source, dest_path.open("xb") as destination:
                shutil.copyfileobj(source, destination)
            if self._compute_sha256(dest_path) != sha256:
                raise OSError("Hash divergente após cópia para a Geladeira")
            os.chmod(dest_path, stat.S_IREAD)
        except OSError as exc:
            dest_path.unlink(missing_ok=True)
            return False, f"Não foi possível preparar congelamento ({exc}).", None

        entry = FrozenEntry(
            freeze_id=freeze_id,
            original_path=str(resolved),
            frozen_filename=frozen_filename,
            frozen_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            sha256=sha256,
            size_bytes=size_bytes,
            original_mode=stat.S_IMODE(original_stat.st_mode),
            injection_count=injection_count,
            infection_count=infection_count,
            rules_triggered=sorted(set(rules_triggered)),
            reason="Congelado na Geladeira Suite Play: identificado indício de mau uso / ameaça heurística.",
            status="CONGELADO",
        )

        try:
            entries = self.load_entries(only_frozen=False, strict=True)
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            return False, f"Índice da Geladeira inválido; original preservado e cópia de recuperação em '{dest_path}'.", None
        entries.append(entry)
        try:
            self._save_entries(entries)
        except OSError as exc:
            return False, f"Índice não salvo; original preservado e cópia de recuperação em '{dest_path}' ({exc}).", None
        try:
            # Verifica novamente o original antes de removê-lo; alterações concorrentes ficam intactas.
            latest_stat = resolved.stat()
            if (latest_stat.st_dev, latest_stat.st_ino, latest_stat.st_size, latest_stat.st_mtime_ns) != (
                original_stat.st_dev, original_stat.st_ino, original_stat.st_size, original_stat.st_mtime_ns
            ) or self._compute_sha256(resolved) != sha256:
                return False, "Original alterado durante o congelamento; cópia mantida na Geladeira.", None
            resolved.unlink()
        except OSError as exc:
            return False, f"Cópia registrada, mas original não removido ({exc}).", None

        msg = (
            f"CONGELADO [{freeze_id}]: O item suspeito '{resolved.name}' encontra-se congelado na Geladeira, "
            "pois foi identificado mau uso."
        )
        return True, msg, entry

    def thaw_file(self, freeze_id: str, custom_restore_path: Optional[Path] = None) -> Tuple[bool, str]:
        """Descongela um arquivo da Geladeira restaurando-o ao local original (ex.: após revisão de falso positivo)."""
        entries = self.load_entries(only_frozen=False)
        target_entry = next(
            (e for e in entries if e.freeze_id.upper() == freeze_id.strip().upper() and e.status == "CONGELADO"),
            None,
        )
        if target_entry is None:
            return False, f"Item congelado '{freeze_id}' não encontrado na Geladeira ativa."

        frozen_file = self.freezer_dir / target_entry.frozen_filename
        if frozen_file.parent != self.freezer_dir or frozen_file.is_symlink():
            return False, "Registro da Geladeira inválido ou link simbólico."
        if not frozen_file.exists():
            return False, f"Arquivo físico '{target_entry.frozen_filename}' não encontrado na pasta da Geladeira."
        try:
            if self._compute_sha256(frozen_file) != target_entry.sha256:
                return False, "SHA-256 divergente; restauração bloqueada para preservar a evidência."
        except OSError as exc:
            return False, f"Não foi possível verificar SHA-256 ({exc})."

        restore_dest = (custom_restore_path or Path(target_entry.original_path)).expanduser()
        if restore_dest.exists() or restore_dest.is_symlink():
            return (
                False,
                f"Já existe um arquivo em '{restore_dest}'. Remova-o ou escolha outro destino antes de descongelar.",
            )

        try:
            restore_dest.parent.mkdir(parents=True, exist_ok=True)
            with frozen_file.open("rb") as source, restore_dest.open("xb") as destination:
                shutil.copyfileobj(source, destination)
            if self._compute_sha256(restore_dest) != target_entry.sha256:
                restore_dest.unlink(missing_ok=True)
                return False, "SHA-256 divergente após restauração; item congelado preservado."
            if target_entry.original_mode:
                os.chmod(restore_dest, target_entry.original_mode)
        except OSError as exc:
            return False, f"Falha ao descongelar item '{freeze_id}': {exc}"

        target_entry.status = "DESCONGELADO"
        try:
            self._save_entries(entries)
        except OSError as exc:
            return False, f"Arquivo restaurado em '{restore_dest}', mas índice não atualizado ({exc})."
        try:
            frozen_file.chmod(stat.S_IREAD | stat.S_IWRITE)
            frozen_file.unlink()
        except OSError:
            return True, f"Restaurado em '{restore_dest}'; cópia adicional ainda em '{frozen_file}'."
        return True, f"Item '{freeze_id}' descongelado e restaurado em '{restore_dest}'."
