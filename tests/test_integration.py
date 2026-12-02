"""Pruebas de extremo a extremo: servicio real + clamd real + IPC + EICAR."""
from __future__ import annotations

import time
import zipfile
from pathlib import Path

import pytest

from sylredav.core.engine import ClientIdentity
from sylredav.ipc.client import IpcClient, RemoteError


def wait(pred, timeout=60, step=0.2):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(step)
    raise AssertionError("tiempo de espera agotado")


def make_sample_tree(root: Path, eicar: bytes) -> dict:
    (root / "sub" / "deep").mkdir(parents=True)
    for i in range(50):
        (root / "sub" / f"limpio{i}.txt").write_text(f"archivo limpio {i}")
    bad = root / "sub" / "deep" / "factura.pdf.exe"
    bad.write_bytes(eicar)
    z = root / "adjunto.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("dentro/virus.com", eicar)
    (root / "nombre con ñ y espacios.bin").write_bytes(b"MZ" + eicar)
    return {"exe": bad, "zip": z}


def test_engine_status(service):
    host, sock = service
    c = IpcClient(sock)
    assert c.call("ping") == "pong"
    st = c.call("status")
    assert st["engine"]["state"] == "running"
    assert st["engine"]["version"].startswith("ClamAV 1.")
    assert st["protection"]["level"] in ("warning", "danger", "protected")


def test_custom_scan_detects_eicar_and_quarantine_flow(service, tmp_path, eicar_bytes):
    host, sock = service
    c = IpcClient(sock)
    target = tmp_path / "muestras"
    target.mkdir()
    files = make_sample_tree(target, eicar_bytes)

    st = c.call("scan.start", kind="custom", paths=[str(target)])
    assert st["state"] == "running"
    with pytest.raises(RemoteError, match="en curso"):
        c.call("scan.start", kind="custom", paths=[str(target)])
    final = wait(lambda: (s := c.call("scan.status")) and s["state"] != "running" and s)
    assert final["state"] == "completed", final
    assert final["files"] == 53 and final["threats"] == 3, final
    assert final["progress"] == 1.0

    threats = c.call("threats.list", active_only=True)
    paths = {t["path"] for t in threats}
    assert str(files["exe"]) in paths and str(files["zip"]) in paths
    st = c.call("status")
    assert st["threats"]["active"] == 3 and st["protection"]["level"] == "danger"
    assert st["last_scan"]["threats"] == 3

    # Usuario estándar: puede aislar, NO puede restaurar ni eliminar
    exe_threat = next(t for t in threats if t["path"] == str(files["exe"]))
    res = c.call("threats.quarantine", id=exe_threat["id"])
    assert res["original_removed"] and not files["exe"].exists()
    qid = res["quarantine_id"]
    std_user = ClientIdentity("usuario", is_admin=False)
    from sylredav.core.engine import AccessDenied
    with pytest.raises(AccessDenied):
        host.core.handle("quarantine.restore", {"id": qid}, std_user)
    with pytest.raises(AccessDenied):
        host.core.handle("settings.set", {"changes": {"resident_enabled": False}}, std_user)

    from conftest import is_admin
    if not is_admin():
        pytest.skip("El resto requiere ejecutar las pruebas como administrador")
    # Administrador (root/elevado) restaura y el archivo vuelve intacto
    restored = c.call("quarantine.restore", id=qid)["path"]
    assert Path(restored).read_bytes() == eicar_bytes
    # Eliminar amenaza = aislar + destruir
    zip_threat = next(t for t in threats if t["path"] == str(files["zip"]))
    assert c.call("threats.delete", id=zip_threat["id"])["deleted"]
    assert not files["zip"].exists()
    assert c.call("quarantine.list") == []
    with pytest.raises(RemoteError):
        c.call("threats.quarantine", id=zip_threat["id"])   # ya gestionada


def test_cancel_scan(service, tmp_path):
    host, sock = service
    c = IpcClient(sock)
    big = tmp_path / "muchos"
    big.mkdir()
    for i in range(4000):
        (big / f"f{i}.dat").write_bytes(b"A" * 2048)
    c.call("scan.start", kind="custom", paths=[str(big)])
    time.sleep(0.3)
    assert c.call("scan.cancel") is True
    final = wait(lambda: (s := c.call("scan.status")) and s["state"] != "running" and s)
    assert final["state"] == "cancelled" and final["files"] < 4000
    hist = c.call("history.scans")
    assert hist[0]["status"] == "cancelled"


def test_invalid_requests_are_rejected(service):
    _, sock = service
    c = IpcClient(sock)
    for kwargs in ({"kind": "custom", "paths": ["relativa"]},
                   {"kind": "custom", "paths": ["/no/existe"]},
                   {"kind": "custom", "paths": "/etc"},
                   {"kind": "rm -rf"}):
        with pytest.raises(RemoteError):
            c.call("scan.start", **kwargs)
    with pytest.raises(RemoteError):
        c.call("no.existe")
    with pytest.raises(RemoteError):
        c.call("logs.tail", name="../../etc/passwd")
    assert any("Servicio listo" in ln for ln in c.call("logs.tail", name="service"))


def test_engine_recovers_after_crash(service):
    host, sock = service
    c = IpcClient(sock)
    pid = c.call("status")["engine"]["pid"]
    import os
    import signal
    os.kill(pid, signal.SIGTERM if os.name == "nt" else signal.SIGKILL)
    wait(lambda: c.call("status")["engine"]["state"] != "running", 30)
    st = wait(lambda: (s := c.call("status"))["engine"]["state"] == "running" and s, 120)
    assert st["engine"]["pid"] != pid and st["engine"]["restarts"] >= 1


def test_resident_protection_quarantines_new_file(service_resident, eicar_bytes):
    host, sock, watched = service_resident
    c = IpcClient(sock)
    wait(lambda: c.call("status")["resident"]["running"], 20)
    (watched / "limpio.txt").write_text("hola")
    bad = watched / "descarga" / "setup.exe"
    bad.parent.mkdir()
    bad.write_bytes(eicar_bytes)
    ev = wait(lambda: [e for e in c.call("events.since", id=0) if e["kind"] == "threat"], 30)
    assert ev[0]["data"]["action"] == "quarantined"
    assert not bad.exists() and (watched / "limpio.txt").exists()
    items = c.call("quarantine.list")
    assert len(items) == 1 and items[0]["original_path"] == str(bad)
    rs = c.call("status")["resident"]
    assert rs["threats"] == 1 and rs["files_scanned"] >= 2
