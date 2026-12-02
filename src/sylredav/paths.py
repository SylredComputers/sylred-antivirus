"""Rutas de la aplicación.

Instalación (solo lectura):   C:\\Program Files\\Sylred Antivirus\\
  clamav\\                    binarios oficiales de ClamAV (clamd, freshclam, certs)
Datos (SYSTEM + Administradores): C:\\ProgramData\\SylredAV\\
  db\\           firmas de virus (.cvd/.cld)
  quarantine\\   archivos en cuarentena cifrados
  conf\\         clamd.conf, freshclam.conf, settings.json, quarantine.key
  logs\\         registros del servicio, clamd y freshclam
  state\\        base de datos de historial (SQLite)
"""
from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from . import APP_ID

PIPE_NAME = r"\\.\pipe\SylredAV"


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def install_dir() -> Path:
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def data_dir() -> Path:
    # La variable de entorno solo se admite en desarrollo/pruebas: en la versión
    # empaquetada la ruta de datos es fija para que nadie pueda redirigirla.
    override = os.environ.get("SYLREDAV_DATA")
    if override and not is_frozen():
        return Path(override)
    if os.name == "nt":
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / APP_ID
    return Path("/var/lib/sylredav")


def user_dir() -> Path:
    """Carpeta por usuario (logs de la GUI). No requiere privilegios."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return base / APP_ID


def ipc_address() -> str:
    if os.name == "nt":
        return PIPE_NAME
    return os.environ.get("SYLREDAV_SOCKET") or str(data_dir() / "ipc.sock")


@dataclass(frozen=True)
class AppPaths:
    root: Path

    @property
    def db_dir(self) -> Path: return self.root / "db"
    @property
    def quarantine_dir(self) -> Path: return self.root / "quarantine"
    @property
    def conf_dir(self) -> Path: return self.root / "conf"
    @property
    def logs_dir(self) -> Path: return self.root / "logs"
    @property
    def state_dir(self) -> Path: return self.root / "state"
    @property
    def settings_file(self) -> Path: return self.conf_dir / "settings.json"
    @property
    def clamd_conf(self) -> Path: return self.conf_dir / "clamd.conf"
    @property
    def freshclam_conf(self) -> Path: return self.conf_dir / "freshclam.conf"
    @property
    def quarantine_key(self) -> Path: return self.conf_dir / "quarantine.key"
    @property
    def tmp_dir(self) -> Path: return self.root / "tmp"
    @property
    def history_db(self) -> Path: return self.state_dir / "history.sqlite3"

    def all_dirs(self) -> list[Path]:
        return [self.root, self.db_dir, self.quarantine_dir, self.conf_dir,
                self.logs_dir, self.state_dir, self.tmp_dir]

    def ensure(self) -> None:
        for d in self.all_dirs():
            d.mkdir(parents=True, exist_ok=True)


def app_paths() -> AppPaths:
    return AppPaths(data_dir())


@dataclass(frozen=True)
class ClamAVBinaries:
    clamd: Path
    freshclam: Path
    certs_dir: Path | None
    bundled: bool


def locate_clamav() -> ClamAVBinaries:
    """Localiza los binarios de ClamAV: primero los incluidos en la instalación,
    después (solo en desarrollo) los del sistema."""
    exe = ".exe" if os.name == "nt" else ""
    bundled = install_dir() / "clamav"
    if (bundled / f"clamd{exe}").is_file():
        certs = bundled / "certs"
        return ClamAVBinaries(bundled / f"clamd{exe}", bundled / f"freshclam{exe}",
                              certs if certs.is_dir() else None, True)
    if not is_frozen():
        found_clamd = os.environ.get("SYLREDAV_CLAMD") or shutil.which("clamd")
        found_fresh = os.environ.get("SYLREDAV_FRESHCLAM") or shutil.which("freshclam")
        if found_clamd and found_fresh:
            certs = None
            for c in (Path("/etc/certs"), Path("/etc/clamav/certs")):
                if c.is_dir():
                    certs = c
            return ClamAVBinaries(Path(found_clamd), Path(found_fresh), certs, False)
    raise FileNotFoundError(
        f"No se encuentran los binarios de ClamAV en {bundled}. Reinstale la aplicación."
    )
