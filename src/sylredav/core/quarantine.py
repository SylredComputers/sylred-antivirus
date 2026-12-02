"""Cuarentena cifrada.

Cada archivo se cifra con AES-256-GCM (clave local de 32 bytes) antes de borrar
el original, de modo que:
  * no puede ejecutarse ni abrirse por accidente,
  * otros antivirus no lo vuelven a detectar,
  * cualquier manipulación se detecta al restaurar (etiqueta GCM + SHA-256).
La carpeta y la clave solo son accesibles para SYSTEM y Administradores.

Formato .sqf: b"SYLQ1\\0" | nonce(12) | datos cifrados | tag(16)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import stat
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ..validation import ValidationError, validate_local_path
from ..winplat.security import delete_on_reboot, harden_file
from .history import History

log = logging.getLogger(__name__)

MAGIC = b"SYLQ1\x00"
CHUNK = 1024 * 1024
TAG_LEN = 16


class QuarantineError(Exception):
    pass


@dataclass
class QuarantineOutcome:
    quarantine_id: int
    original_removed: bool
    pending_reboot: bool


def _load_or_create_key(path: Path) -> bytes:
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise QuarantineError("La clave de cuarentena está dañada")
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    harden_file(path)
    return key


def _remove_file(path: Path) -> tuple[bool, bool]:
    """Borra el original. Devuelve (borrado, pendiente_de_reinicio)."""
    for attempt in range(2):
        try:
            os.remove(path)
            return True, False
        except FileNotFoundError:
            return True, False
        except PermissionError:
            if attempt == 0:
                try:  # atributo de solo lectura
                    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
                    continue
                except OSError:
                    pass
            break
        except OSError:
            break
    return False, delete_on_reboot(path)


class Quarantine:
    def __init__(self, directory: Path, key_file: Path, history: History):
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)
        self.history = history
        self._key = _load_or_create_key(key_file)

    # ---------------------------------------------------------------- aislar
    def isolate(self, path: str, signature: str, threat_id: int | None) -> QuarantineOutcome:
        try:
            src = validate_local_path(path)
        except ValidationError as exc:
            raise QuarantineError(str(exc)) from exc
        if src.is_symlink() or not src.is_file():
            raise QuarantineError("Solo pueden ponerse en cuarentena archivos normales")
        if self.dir in src.parents:
            raise QuarantineError("El archivo ya está en la cuarentena")

        stored_name = uuid.uuid4().hex + ".sqf"
        dest = self.dir / stored_name
        tmp = self.dir / (stored_name + ".part")
        nonce = secrets.token_bytes(12)
        enc = Cipher(algorithms.AES(self._key), modes.GCM(nonce)).encryptor()
        enc.authenticate_additional_data(stored_name.encode())
        digest = hashlib.sha256()
        size = 0
        try:
            with open(src, "rb") as fin, open(tmp, "wb") as fout:
                fout.write(MAGIC + nonce)
                while chunk := fin.read(CHUNK):
                    size += len(chunk)
                    digest.update(chunk)
                    fout.write(enc.update(chunk))
                fout.write(enc.finalize())
                fout.write(enc.tag)
                fout.flush()
                os.fsync(fout.fileno())
            os.replace(tmp, dest)
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise QuarantineError(f"No se puede leer o copiar el archivo: {exc.strerror}") from exc

        sha = digest.hexdigest()
        meta = {"original_path": str(src), "signature": signature, "sha256": sha,
                "size": size, "quarantined": time.time(), "threat_id": threat_id}
        (self.dir / (stored_name + ".json")).write_text(
            json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")

        removed, pending = _remove_file(src)
        qid = self.history.add_quarantine(threat_id, str(src), signature, sha, size, stored_name)
        if threat_id is not None:
            self.history.set_threat_status(threat_id, "quarantined", qid)
        log.warning("Cuarentena: %s (%s) -> %s%s", src, signature, stored_name,
                    "" if removed else " [original bloqueado: se borrará al reiniciar]"
                    if pending else " [NO se pudo borrar el original]")
        return QuarantineOutcome(qid, removed, pending)

    # ------------------------------------------------------------- restaurar
    def restore(self, qid: int) -> str:
        item = self.history.quarantine_item(qid)
        if not item or item["status"] != "stored":
            raise QuarantineError("El elemento no existe en la cuarentena")
        try:
            target = validate_local_path(item["original_path"], must_exist=False)
        except ValidationError as exc:
            raise QuarantineError(f"Ruta original no válida: {exc}") from exc
        stored = self.dir / item["stored_name"]
        if not stored.is_file():
            raise QuarantineError("Falta el archivo cifrado de la cuarentena")

        target.parent.mkdir(parents=True, exist_ok=True)
        final = target
        n = 1
        while final.exists():
            final = target.with_name(f"{target.stem} (restaurado {n}){target.suffix}")
            n += 1
        tmp = final.with_name(final.name + f".{uuid.uuid4().hex[:8]}.restoring")
        total = stored.stat().st_size
        try:
            with open(stored, "rb") as fin:
                if fin.read(len(MAGIC)) != MAGIC:
                    raise QuarantineError("Formato de cuarentena desconocido")
                nonce = fin.read(12)
                body_len = total - len(MAGIC) - 12 - TAG_LEN
                if body_len < 0:
                    raise QuarantineError("Archivo de cuarentena truncado")
                fin.seek(total - TAG_LEN)
                tag = fin.read(TAG_LEN)
                fin.seek(len(MAGIC) + 12)
                dec = Cipher(algorithms.AES(self._key), modes.GCM(nonce, tag)).decryptor()
                dec.authenticate_additional_data(item["stored_name"].encode())
                digest = hashlib.sha256()
                remaining = body_len
                with open(tmp, "xb") as fout:
                    while remaining > 0:
                        chunk = fin.read(min(CHUNK, remaining))
                        if not chunk:
                            raise QuarantineError("Archivo de cuarentena truncado")
                        remaining -= len(chunk)
                        plain = dec.update(chunk)
                        digest.update(plain)
                        fout.write(plain)
                    fout.write(dec.finalize())   # verifica la etiqueta GCM
            if digest.hexdigest() != item["sha256"]:
                raise QuarantineError("La huella SHA-256 no coincide")
            os.replace(tmp, final)
        except InvalidTag as exc:
            tmp.unlink(missing_ok=True)
            raise QuarantineError("El archivo de cuarentena ha sido manipulado") from exc
        except QuarantineError:
            tmp.unlink(missing_ok=True)
            raise
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise QuarantineError(f"No se puede restaurar: {exc.strerror}") from exc

        self._purge_files(item["stored_name"])
        self.history.set_quarantine_status(qid, "restored")
        if item["threat_id"]:
            self.history.set_threat_status(item["threat_id"], "restored")
        log.warning("Restaurado desde cuarentena: %s -> %s", item["stored_name"], final)
        return str(final)

    # -------------------------------------------------------------- eliminar
    def delete(self, qid: int) -> None:
        item = self.history.quarantine_item(qid)
        if not item or item["status"] != "stored":
            raise QuarantineError("El elemento no existe en la cuarentena")
        self._purge_files(item["stored_name"])
        self.history.set_quarantine_status(qid, "deleted")
        if item["threat_id"]:
            self.history.set_threat_status(item["threat_id"], "deleted")
        log.warning("Eliminado definitivamente de la cuarentena: %s (%s)",
                    item["original_path"], item["signature"])

    def _purge_files(self, stored_name: str) -> None:
        # Al estar cifrado, borrar el contenedor equivale a destruir la muestra.
        for p in (self.dir / stored_name, self.dir / (stored_name + ".json")):
            try:
                p.unlink(missing_ok=True)
            except OSError as exc:
                log.error("No se pudo borrar %s: %s", p, exc)

    def cleanup_partials(self) -> None:
        for p in self.dir.glob("*.part"):
            p.unlink(missing_ok=True)
