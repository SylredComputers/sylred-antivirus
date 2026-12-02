"""Fixtures de prueba con ClamAV REAL (clamd + freshclam del sistema).

El archivo EICAR se genera en tiempo de ejecución: no se guarda en el repositorio
para que otros antivirus (p. ej. Windows Defender) no marquen el código fuente.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sylredav.paths import AppPaths, locate_clamav  # noqa: E402

# Cadena EICAR invertida (inofensiva) -> se reconstruye al ejecutar
_EICAR_REV = r"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X"
SIG_NAME = "Sylred.Test.EICAR"


def eicar() -> bytes:
    return _EICAR_REV[::-1].encode("ascii")


def write_test_signatures(db_dir: Path) -> None:
    db_dir.mkdir(parents=True, exist_ok=True)
    data = eicar()
    # Firma por hash (archivo exacto) y firma de contenido (detecta dentro de ZIP, etc.)
    (db_dir / "sylred-test.hdb").write_text(
        f"{hashlib.md5(data).hexdigest()}:{len(data)}:{SIG_NAME}.Hash\n")
    (db_dir / "sylred-test.ndb").write_text(f"{SIG_NAME}.Body:0:*:{data[:48].hex()}\n")


@pytest.fixture
def eicar_bytes() -> bytes:
    return eicar()


@pytest.fixture
def app_paths_tmp(tmp_path: Path) -> AppPaths:
    p = AppPaths(tmp_path / "data")
    p.ensure()
    return p


def _start_host(paths: AppPaths, settings: dict):
    from sylredav.core.engine import DevOptions
    from sylredav.service.host import ServiceHost

    write_test_signatures(paths.db_dir)
    paths.settings_file.write_text(json.dumps(settings))
    if os.name == "nt":
        sock = rf"\\.\pipe\SylredAV-test-{uuid.uuid4().hex[:8]}"
    else:
        sock = str(paths.root / "ipc.sock")
    host = ServiceHost(paths, address=sock, dev=DevOptions(auto_update=False), console=False)
    host.start()
    assert host.core.engine.wait_ready(90), f"clamd no arrancó: {host.core.engine.info()}"
    deadline = time.time() + 5
    while os.name != "nt" and not Path(sock).exists() and time.time() < deadline:
        time.sleep(0.05)
    time.sleep(0.2)
    return host, sock


def _require_clamav() -> None:
    try:
        locate_clamav()
    except FileNotFoundError:
        pytest.skip("ClamAV no disponible (ejecute scripts/fetch_clamav.ps1 en Windows)")


def is_admin() -> bool:
    if os.name == "nt":
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


@pytest.fixture
def service(app_paths_tmp: AppPaths):
    _require_clamav()
    host, sock = _start_host(app_paths_tmp, {"resident_enabled": False, "clamd_port": 3410})
    yield host, sock
    host.stop()


@pytest.fixture
def service_resident(app_paths_tmp: AppPaths, tmp_path: Path):
    _require_clamav()
    watched = tmp_path / "vigilada"
    watched.mkdir()
    host, sock = _start_host(app_paths_tmp, {"resident_enabled": True, "clamd_port": 3420,
                                             "resident_extra_paths": [str(watched)]})
    yield host, sock, watched
    host.stop()
