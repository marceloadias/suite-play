"""Geladeira de Itens Congelados (FreezerVault) do Suite Play (suiteplay.app).

Quando o scanner identifica um arquivo suspeito ou com indício de mau uso:
1. Para indicadores da lista negra, renomeia o próprio arquivo para `.null`,
   sem copiar ou alterar seu conteúdo. Para outras ameaças heurísticas, copia
   o arquivo para `geladeira/` como `.frozen` antes de remover o original.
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
    reason: str = "Preventively frozen: suspicious activity indicator detected."
    status: str = "CONGELADO"  # "CONGELADO" | "DESCONGELADO"
    neutralized_sha256: str = ""
    neutralized_path: str = ""
    storage_mode: str = "copy"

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
                raw.get("reason", "Preventively frozen: suspicious activity indicator detected.")
            ),
            status=str(raw.get("status", "CONGELADO")),
            neutralized_sha256=str(raw.get("neutralized_sha256", "")),
            neutralized_path=str(raw.get("neutralized_path", "")),
            storage_mode=str(raw.get("storage_mode", "copy")),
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
                raise ValueError("Invalid freezer index format")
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
            return True, "Inaccessible path"

        res_str_low = str(resolved).lower()

        # 1. Nunca congelar arquivos que já estão dentro da própria pasta de dados/geladeira ou do código do Suite Play
        own_roots = [self.data_dir.resolve(), self._suiteplay_package_root]
        project_root = self._suiteplay_package_root.parent
        if (project_root / "pyproject.toml").exists():
            own_roots.append(project_root)
        for own_root in (*own_roots, Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve()):
            try:
                resolved.relative_to(own_root)
                return True, "Protected internal Suite Play file"
            except ValueError:
                pass

        for ext_root in self._extra_protected:
            try:
                resolved.relative_to(ext_root)
                return True, "Protected directory"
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
                    return True, "File in a protected Windows directory"
        elif sys.platform == "darwin":
            for mac_prefix in ("/system/", "/library/", "/usr/", "/bin/", "/sbin/", "/applications/", "/private/", "/opt/"):
                if res_str_low.startswith(mac_prefix):
                    return True, "File in a protected macOS directory"
        else:
            for lin_prefix in ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/", "/boot/", "/opt/", "/var/"):
                if res_str_low.startswith(lin_prefix):
                    return True, "File in a protected Linux directory"

        return False, ""

    def freeze_file(
        self,
        target_path: Path,
        injection_count: int,
        infection_count: int,
        rules_triggered: List[str],
        nullify_blacklist: bool = False,
    ) -> Tuple[bool, str, Optional[FrozenEntry]]:
        """Congela um arquivo com cópia verificada antes de remover o caminho original."""
        if nullify_blacklist:
            return self._freeze_blacklist_without_copy(
                target_path, injection_count, infection_count, rules_triggered,
            )
        if target_path.is_symlink():
            return False, "Symbolic link was not moved for safety.", None
        if not target_path.exists() or not target_path.is_file():
            return False, "File is no longer at its original path.", None

        is_prot, prot_reason = self.is_os_or_self_protected(target_path)
        if is_prot:
            return False, f"Mantido no local ({prot_reason} — alerta registrado sem mover).", None

        try:
            resolved = target_path.resolve()
            original_stat = resolved.stat()
            if original_stat.st_nlink > 1:
                return False, "File with multiple hard links was not moved for safety.", None
            size_bytes = original_stat.st_size
            sha256 = self._compute_sha256(resolved)
        except OSError as exc:
            return False, f"Could not prepare freezing ({exc}).", None

        freeze_id = f"FRZ-{uuid.uuid4().hex.upper()}"
        safe_base = "".join(c if (c.isalnum() or c in "._-") else "_" for c in resolved.name)[:60]
        frozen_filename = f"{freeze_id}__{safe_base}.frozen"
        dest_path = self.freezer_dir / frozen_filename

        try:
            with resolved.open("rb") as source, dest_path.open("xb") as destination:
                shutil.copyfileobj(source, destination)
            if self._compute_sha256(dest_path) != sha256:
                raise OSError("Hash mismatch after copying to the freezer")
            os.chmod(dest_path, stat.S_IREAD)
        except OSError as exc:
            dest_path.unlink(missing_ok=True)
            return False, f"Could not prepare freezing ({exc}).", None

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
            reason="Frozen in the Suite Play Freezer: suspicious activity or heuristic threat indicator.",
            status="CONGELADO",
        )

        try:
            entries = self.load_entries(only_frozen=False, strict=True)
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            return False, f"Invalid freezer index; original preserved and recovery copy at '{dest_path}'.", None
        entries.append(entry)
        try:
            self._save_entries(entries)
        except OSError as exc:
            return False, f"Index not saved; original preserved and recovery copy at '{dest_path}' ({exc}).", None
        try:
            # Verifica novamente o original antes de removê-lo; alterações concorrentes ficam intactas.
            latest_stat = resolved.stat()
            if (latest_stat.st_dev, latest_stat.st_ino, latest_stat.st_size, latest_stat.st_mtime_ns) != (
                original_stat.st_dev, original_stat.st_ino, original_stat.st_size, original_stat.st_mtime_ns
            ) or self._compute_sha256(resolved) != sha256:
                return False, "Original changed during freezing; copy retained in the freezer.", None
            resolved.unlink()
        except OSError as exc:
            return False, f"Copy registered, but original was not removed ({exc}).", None

        msg = f"FROZEN [{freeze_id}]: Suspicious item '{resolved.name}' was moved to the freezer."
        return True, msg, entry

    def _freeze_blacklist_without_copy(
        self, target_path: Path, injection_count: int, infection_count: int,
        rules_triggered: List[str],
    ) -> Tuple[bool, str, Optional[FrozenEntry]]:
        if target_path.is_symlink() or not target_path.is_file():
            return False, "File is missing or is a symbolic link.", None
        protected, reason = self.is_os_or_self_protected(target_path)
        if protected:
            return False, f"Protected file was not changed ({reason}).", None
        try:
            resolved = target_path.resolve()
            original_stat = resolved.stat()
            if original_stat.st_nlink > 1:
                return False, "File with multiple hard links was not changed.", None
            sha256 = self._compute_sha256(resolved)
            entries = self.load_entries(strict=True)
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            return False, f"Could not prepare .null rename ({exc}).", None
        freeze_id = f"FRZ-{uuid.uuid4().hex.upper()}"
        null_path = resolved.with_name(resolved.name + ".null")
        if null_path.exists() or null_path.is_symlink():
            null_path = resolved.with_name(f"{resolved.name}.{freeze_id}.null")
        entry = FrozenEntry(
            freeze_id=freeze_id, original_path=str(resolved), frozen_filename="",
            frozen_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            sha256=sha256, size_bytes=original_stat.st_size, original_mode=stat.S_IMODE(original_stat.st_mode),
            injection_count=injection_count, infection_count=infection_count,
            rules_triggered=sorted(set(rules_triggered)),
            reason="Blacklisted address: file renamed to .null without a copy.",
            neutralized_sha256=sha256,
            neutralized_path=str(null_path), storage_mode="renamed_null",
        )
        entries.append(entry)
        try:
            self._save_entries(entries)
            latest = resolved.stat()
            if (latest.st_dev, latest.st_ino, latest.st_size, latest.st_mtime_ns) != (
                original_stat.st_dev, original_stat.st_ino, original_stat.st_size, original_stat.st_mtime_ns
            ) or self._compute_sha256(resolved) != sha256:
                return False, "Original changed before .null rename; no copy was created.", None
            if null_path.exists() or null_path.is_symlink():
                return False, ".null destination appeared during freezing; original was preserved.", None
            resolved.rename(null_path)
            return True, f"FROZEN [{freeze_id}]: renamed to '{null_path.name}' without a copy.", entry
        except OSError as exc:
            return False, f"Could not finish .null rename ({exc}); inspect '{null_path}'.", None

    def _thaw_renamed_null(
        self, entry: FrozenEntry, entries: List[FrozenEntry], custom_restore_path: Optional[Path],
    ) -> Tuple[bool, str]:
        null_path = Path(entry.neutralized_path)
        original = Path(entry.original_path)
        destination = (custom_restore_path or original).expanduser()
        if (null_path.parent != original.parent or not null_path.name.startswith(original.name + ".")
                or null_path.suffix != ".null" or null_path.is_symlink() or not null_path.is_file()):
            return False, "Recorded .null file is missing or invalid."
        if destination.exists() or destination.is_symlink():
            return False, f"Restore destination already exists: '{destination}'."
        try:
            if self._compute_sha256(null_path) != entry.neutralized_sha256:
                return False, ".null file changed since freezing; restoration blocked."
            null_path.rename(destination)
            if entry.original_mode:
                os.chmod(destination, entry.original_mode)
            entry.status = "DESCONGELADO"
            self._save_entries(entries)
            return True, f"Restored original file to '{destination}'."
        except OSError as exc:
            return False, f"Could not restore .null file ({exc})."

    def thaw_file(self, freeze_id: str, custom_restore_path: Optional[Path] = None) -> Tuple[bool, str]:
        """Descongela um arquivo da Geladeira restaurando-o ao local original (ex.: após revisão de falso positivo)."""
        entries = self.load_entries(only_frozen=False)
        target_entry = next(
            (e for e in entries if e.freeze_id.upper() == freeze_id.strip().upper() and e.status == "CONGELADO"),
            None,
        )
        if target_entry is None:
            return False, f"Frozen item '{freeze_id}' not found in the active freezer."

        if target_entry.storage_mode == "renamed_null":
            return self._thaw_renamed_null(target_entry, entries, custom_restore_path)

        frozen_file = self.freezer_dir / target_entry.frozen_filename
        if frozen_file.parent != self.freezer_dir or frozen_file.is_symlink():
            return False, "Invalid freezer entry or symbolic link."
        if not frozen_file.exists():
            return False, f"Stored file '{target_entry.frozen_filename}' not found in the freezer."
        try:
            if self._compute_sha256(frozen_file) != target_entry.sha256:
                return False, "SHA-256 mismatch; restoration blocked to preserve evidence."
        except OSError as exc:
            return False, f"Could not verify SHA-256 ({exc})."

        restore_dest = (custom_restore_path or Path(target_entry.original_path)).expanduser()
        null_path = Path(target_entry.neutralized_path) if target_entry.neutralized_path else None
        if null_path is not None:
            original = Path(target_entry.original_path)
            if (null_path.parent != original.parent or not null_path.name.startswith(original.name + ".")
                    or null_path.suffix != ".null" or null_path.is_symlink()):
                return False, "Invalid .null path in freezer entry."
            if null_path.exists() and self._compute_sha256(null_path) != target_entry.neutralized_sha256:
                if custom_restore_path is None:
                    return False, ".null file changed since freezing; use --to to restore to another path."
        restoring_neutralized_original = bool(
            target_entry.neutralized_sha256 and null_path is None and custom_restore_path is None
        )
        if restoring_neutralized_original:
            if restore_dest.is_symlink() or not restore_dest.is_file():
                return False, "Neutralized file is missing or has become a symbolic link."
            if self._compute_sha256(restore_dest) != target_entry.neutralized_sha256:
                return False, "Neutralized file changed since freezing; restoration blocked. Use --to for another path."
        elif restore_dest.exists() or restore_dest.is_symlink():
            return (
                False,
                f"File already exists at '{restore_dest}'. Remove it or choose another destination before restoring.",
            )

        try:
            restore_dest.parent.mkdir(parents=True, exist_ok=True)
            write_dest = (restore_dest.with_name(f".{restore_dest.name}.{freeze_id}.tmp")
                          if restoring_neutralized_original else restore_dest)
            with frozen_file.open("rb") as source, write_dest.open("xb") as destination:
                shutil.copyfileobj(source, destination)
            if self._compute_sha256(write_dest) != target_entry.sha256:
                write_dest.unlink(missing_ok=True)
                return False, "SHA-256 mismatch after restoration; frozen item preserved."
            if target_entry.original_mode:
                os.chmod(write_dest, target_entry.original_mode)
            if restoring_neutralized_original:
                if self._compute_sha256(restore_dest) != target_entry.neutralized_sha256:
                    write_dest.unlink(missing_ok=True)
                    return False, "Neutralized file changed during restoration; original backup preserved."
                os.replace(write_dest, restore_dest)
        except OSError as exc:
            return False, f"Could not restore item '{freeze_id}': {exc}"

        target_entry.status = "DESCONGELADO"
        try:
            self._save_entries(entries)
        except OSError as exc:
            return False, f"File restored to '{restore_dest}', but index was not updated ({exc})."
        if null_path is not None and null_path.is_file() and not null_path.is_symlink():
            try:
                if self._compute_sha256(null_path) == target_entry.neutralized_sha256:
                    null_path.unlink()
            except OSError:
                pass
        try:
            frozen_file.chmod(stat.S_IREAD | stat.S_IWRITE)
            frozen_file.unlink()
        except OSError:
            return True, f"Restored to '{restore_dest}'; additional copy remains at '{frozen_file}'."
        return True, f"Item '{freeze_id}' restored to '{restore_dest}'."
