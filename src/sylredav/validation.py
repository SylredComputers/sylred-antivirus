"""Validación de rutas y parámetros recibidos por IPC o desde la interfaz."""
from __future__ import annotations

import os
import re
from pathlib import Path

MAX_PATH_LEN = 32_000
_DEVICE_PREFIXES = ("\\\\?\\", "\\\\.\\", "//?/", "//./", "\\??\\")
_WIN_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$", re.I)


class ValidationError(ValueError):
    pass


def validate_local_path(raw: object, *, must_exist: bool = True,
                        allow_unc: bool = False) -> Path:
    """Normaliza y valida una ruta local absoluta.

    Rechaza: tipos no texto, bytes nulos, rutas relativas, espacios de nombres de
    dispositivo (\\\\?\\, \\\\.\\), flujos alternativos NTFS (archivo:flujo),
    nombres reservados de Windows y rutas UNC (salvo que se permitan).
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationError("Ruta vacía o no válida")
    if len(raw) > MAX_PATH_LEN or "\x00" in raw:
        raise ValidationError("Ruta demasiado larga o con caracteres no permitidos")
    if any(c in raw for c in "\r\n"):
        raise ValidationError("La ruta contiene saltos de línea")
    if raw.startswith(_DEVICE_PREFIXES):
        raise ValidationError("No se admiten rutas de dispositivo")

    if os.name == "nt":
        if raw.startswith(("\\\\", "//")) and not allow_unc:
            raise ValidationError("No se admiten rutas de red (UNC)")
        drive, rest = os.path.splitdrive(raw)
        if ":" in rest:
            raise ValidationError("No se admiten flujos alternativos de datos")
        for part in re.split(r"[\\/]", rest):
            if part and _WIN_RESERVED.match(part.rstrip(" .")):
                raise ValidationError(f"Nombre reservado de Windows: {part}")
    if not os.path.isabs(raw):
        raise ValidationError("La ruta debe ser absoluta")

    path = Path(os.path.normpath(os.path.abspath(raw)))
    if must_exist and not path.exists():
        raise ValidationError(f"La ruta no existe: {path}")
    return path


def is_within(path: Path, parent: Path) -> bool:
    try:
        a = os.path.normcase(os.path.abspath(path))
        b = os.path.normcase(os.path.abspath(parent))
        return os.path.commonpath([a, b]) == b
    except ValueError:  # unidades distintas en Windows
        return False


def require_int(value: object, name: str, lo: int = 1, hi: int = 2**62) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise ValidationError(f"Parámetro {name} no válido")
    return value
