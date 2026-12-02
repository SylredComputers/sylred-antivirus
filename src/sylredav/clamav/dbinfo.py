"""Lectura de la cabecera de las bases de firmas CVD/CLD de ClamAV.

Cabecera (512 bytes ASCII):
ClamAV-VDB:<fecha>:<versión>:<nº firmas>:<f-level>:<md5>:<firma>:<autor>:<epoch>
"""
from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass
from pathlib import Path

DATABASES = ("main", "daily", "bytecode")


@dataclass
class DbInfo:
    name: str
    file: str
    version: int
    signatures: int
    flevel: int
    built: str | None      # ISO 8601 UTC

    def to_dict(self) -> dict:
        return asdict(self)


def read_header(path: Path) -> DbInfo | None:
    try:
        with path.open("rb") as f:
            raw = f.read(512)
    except OSError:
        return None
    try:
        text = raw.decode("ascii", errors="replace").rstrip("\x00 ")
    except Exception:
        return None
    parts = text.split(":")
    if len(parts) < 9 or parts[0] != "ClamAV-VDB":
        return None
    try:
        version, sigs, flevel = int(parts[2]), int(parts[3]), int(parts[4])
    except ValueError:
        return None
    built = None
    try:
        built = dt.datetime.fromtimestamp(int(parts[8].strip()), dt.timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError):
        pass
    return DbInfo(path.stem, path.name, version, sigs, flevel, built)


def installed_databases(db_dir: Path) -> dict[str, DbInfo]:
    """Devuelve la información de main/daily/bytecode (la versión más alta entre .cvd y .cld)."""
    result: dict[str, DbInfo] = {}
    for name in DATABASES:
        best: DbInfo | None = None
        for ext in (".cvd", ".cld"):
            info = read_header(db_dir / f"{name}{ext}")
            if info and (best is None or info.version > best.version):
                best = info
        if best:
            result[name] = best
    return result


def has_any_database(db_dir: Path) -> bool:
    if not db_dir.is_dir():
        return False
    sig_exts = {".cvd", ".cld", ".hdb", ".hsb", ".ndb", ".ldb", ".cdb", ".mdb",
                ".msb", ".yar", ".yara"}
    return any(p.is_file() and p.suffix.lower() in sig_exts for p in db_dir.iterdir())


def newest_build_time(db_dir: Path) -> dt.datetime | None:
    dbs = installed_databases(db_dir)
    times = [dt.datetime.fromisoformat(d.built) for d in dbs.values() if d.built]
    return max(times) if times else None
