"""Prueba de humo de la interfaz contra un servicio REAL (clamd + EICAR).

Arranca el servicio en modo consola con datos temporales, genera actividad
(análisis con detecciones y cuarentena), abre la GUI y guarda capturas de
cada página. Uso:  QT_QPA_PLATFORM=offscreen python scripts/gui_smoke.py salida/
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from conftest import eicar, write_test_signatures  # noqa: E402
from sylredav.core.engine import DevOptions  # noqa: E402
from sylredav.ipc.client import IpcClient  # noqa: E402
from sylredav.paths import AppPaths  # noqa: E402
from sylredav.service.host import ServiceHost  # noqa: E402


def main(out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="sylredav-gui-"))
    paths = AppPaths(tmp / "data")
    paths.ensure()
    write_test_signatures(paths.db_dir)
    watched = tmp / "Descargas"
    watched.mkdir()
    paths.settings_file.write_text(json.dumps({"clamd_port": 3450, "resident_enabled": True,
                                               "resident_extra_paths": [str(watched)]}))
    sock = str(tmp / "ipc.sock")
    host = ServiceHost(paths, address=sock, dev=DevOptions(auto_update=False))
    host.start()
    assert host.core.engine.wait_ready(90)
    time.sleep(0.5)
    c = IpcClient(sock)

    samples = tmp / "Documentos"
    samples.mkdir()
    for i in range(300):
        (samples / f"informe_{i}.txt").write_text("contenido " * 50)
    (samples / "factura_noviembre.pdf.exe").write_bytes(eicar())
    with zipfile.ZipFile(samples / "adjunto_correo.zip", "w") as z:
        z.writestr("documento.js", eicar())
    c.call("scan.start", kind="custom", paths=[str(samples)])
    while c.call("scan.status")["state"] == "running":
        time.sleep(0.2)
    threats = c.call("threats.list", active_only=True)
    c.call("threats.quarantine", id=threats[0]["id"])
    (watched / "crack_juego.exe").write_bytes(eicar())   # detección en tiempo real
    time.sleep(5)

    from PySide6.QtWidgets import QApplication
    from sylredav.gui.main_window import MainWindow
    from sylredav.gui.theme import apply
    app = QApplication([])
    apply(app)
    win = MainWindow(sock)
    win.resize(1280, 820)

    def pump(sec: float) -> None:
        end = time.time() + sec
        while time.time() < end:
            app.processEvents()
            time.sleep(0.02)

    pump(3)
    for key in ("dashboard", "scan", "threats", "quarantine", "updates", "protection",
                "history", "logs", "settings"):
        win.navigate(key)
        pump(1.5)
        win.grab().save(str(out / f"{key}.png"))
        print("captura", key)
    # análisis en curso (progreso en directo)
    big = tmp / "Grande"
    big.mkdir()
    for i in range(6000):
        (big / f"f{i}.bin").write_bytes(b"B" * 4096)
    win.start_scan("custom", [str(big)])
    pump(2.5)
    win.grab().save(str(out / "scan_running.png"))
    c.call("scan.cancel")
    pump(1)
    win.quit_app()
    host.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "screenshots")))
