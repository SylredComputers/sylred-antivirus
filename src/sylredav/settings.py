"""Configuración persistente con validación estricta de tipos y rangos."""
from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

log = logging.getLogger(__name__)

RESIDENT_ACTIONS = ("quarantine", "alert")
_HOST_RE = re.compile(r"[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]{2,39}\]")


@dataclass
class Settings:
    update_interval_hours: int = 4          # FreshClam: 1..24 h (ClamAV pide no bajar de 1 h)
    outdated_after_hours: int = 48          # aviso de firmas desactualizadas
    resident_enabled: bool = True
    resident_action: str = "quarantine"     # quarantine | alert
    resident_extra_paths: list[str] = field(default_factory=list)
    scan_removable_on_insert: bool = False  # analizar USB automáticamente al conectar
    exclusions: list[str] = field(default_factory=list)
    max_file_size_mb: int = 200
    scan_archives: bool = True
    scan_workers: int = 0                   # 0 = automático
    clamd_port: int = 3310
    notifications: bool = True
    proxy_host: str = ""                    # proxy HTTP para FreshClam (opcional)
    proxy_port: int = 0

    def validate(self) -> None:
        def check_int(name: str, lo: int, hi: int) -> None:
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ValueError(f"{name} debe ser un entero entre {lo} y {hi}")

        check_int("update_interval_hours", 1, 24)
        check_int("outdated_after_hours", 12, 24 * 14)
        check_int("max_file_size_mb", 1, 4000)   # límite interno de ClamAV ~4 GB
        check_int("scan_workers", 0, 32)
        check_int("clamd_port", 1024, 65535)
        for name in ("resident_enabled", "scan_archives", "notifications",
                     "scan_removable_on_insert"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} debe ser verdadero/falso")
        check_int("proxy_port", 0, 65535)
        if not isinstance(self.proxy_host, str) or (
                self.proxy_host and not _HOST_RE.fullmatch(self.proxy_host)):
            raise ValueError("Servidor proxy no válido")
        if self.resident_action not in RESIDENT_ACTIONS:
            raise ValueError("resident_action no válido")
        from .validation import validate_local_path  # evita import circular
        for lst in ("exclusions", "resident_extra_paths"):
            value = getattr(self, lst)
            if not isinstance(value, list) or len(value) > 200:
                raise ValueError(f"{lst} debe ser una lista (máx. 200)")
            setattr(self, lst, [str(validate_local_path(p, must_exist=False)) for p in value])

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Settings":
        known = {f.name for f in fields(cls)}
        s = cls(**{k: v for k, v in data.items() if k in known})
        s.validate()
        return s


class SettingsStore:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._settings = self._load()

    def _load(self) -> Settings:
        if not self.path.exists():
            s = Settings()
            self._write(s)
            return s
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return Settings.from_dict(data)
        except (OSError, ValueError, TypeError) as exc:
            log.error("Configuración no válida (%s); se usan valores por defecto", exc)
            backup = self.path.with_suffix(".json.bad")
            try:
                os.replace(self.path, backup)
            except OSError:
                pass
            s = Settings()
            self._write(s)
            return s

    def _write(self, s: Settings) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".settings-")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(s.to_dict(), f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    @property
    def current(self) -> Settings:
        with self._lock:
            return Settings(**self._settings.to_dict())

    def update(self, changes: dict) -> Settings:
        with self._lock:
            merged = self._settings.to_dict()
            unknown = set(changes) - set(merged)
            if unknown:
                raise ValueError(f"Opciones desconocidas: {', '.join(sorted(unknown))}")
            merged.update(changes)
            new = Settings.from_dict(merged)
            self._write(new)
            self._settings = new
            return Settings(**new.to_dict())
