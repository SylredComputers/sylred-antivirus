from __future__ import annotations

import os
from pathlib import Path

import pytest

from sylredav.core.history import History
from sylredav.core.quarantine import MAGIC, Quarantine, QuarantineError


@pytest.fixture
def q(app_paths_tmp):
    h = History(app_paths_tmp.history_db)
    yield Quarantine(app_paths_tmp.quarantine_dir, app_paths_tmp.quarantine_key, h), h
    h.close()


MARKER = b"SYLRED-MUESTRA-INOFENSIVA-DE-PRUEBA"


def test_isolate_and_restore_roundtrip(q, tmp_path: Path):
    """Sin EICAR: estas pruebas pueden ejecutarse con Windows Defender activo."""
    quar, hist = q
    f = tmp_path / "virus.exe"
    payload = MARKER + os.urandom(3 * 1024 * 1024)   # > 1 bloque
    f.write_bytes(payload)
    tid = hist.add_threat(str(f), "Test.Sig", "scan")
    out = quar.isolate(str(f), "Test.Sig", tid)
    assert out.original_removed and not f.exists()
    item = hist.quarantine_item(out.quarantine_id)
    stored = quar.dir / item["stored_name"]
    raw = stored.read_bytes()
    assert raw.startswith(MAGIC) and MARKER not in raw      # cifrado
    assert hist.threat(tid)["status"] == "quarantined"

    restored = quar.restore(out.quarantine_id)
    assert Path(restored).read_bytes() == payload
    assert not stored.exists()
    assert hist.quarantine_item(out.quarantine_id)["status"] == "restored"
    with pytest.raises(QuarantineError):
        quar.restore(out.quarantine_id)


def test_restore_does_not_overwrite(q, tmp_path: Path):
    quar, hist = q
    f = tmp_path / "doc.txt"
    f.write_text("malo")
    out = quar.isolate(str(f), "Sig", None)
    f.write_text("nuevo archivo legítimo")
    restored = Path(quar.restore(out.quarantine_id))
    assert f.read_text() == "nuevo archivo legítimo"
    assert restored.name == "doc (restaurado 1).txt" and restored.read_text() == "malo"


def test_tampering_is_detected(q, tmp_path: Path):
    quar, hist = q
    f = tmp_path / "a.bin"
    f.write_bytes(b"x" * 5000)
    out = quar.isolate(str(f), "Sig", None)
    stored = quar.dir / hist.quarantine_item(out.quarantine_id)["stored_name"]
    data = bytearray(stored.read_bytes())
    data[100] ^= 0xFF
    stored.write_bytes(bytes(data))
    with pytest.raises(QuarantineError, match="manipulado"):
        quar.restore(out.quarantine_id)
    assert not f.exists()   # no deja restos descifrados
    assert not list(tmp_path.glob("*.restoring"))


def test_delete_and_rejections(q, tmp_path: Path):
    quar, hist = q
    f = tmp_path / "b.bin"
    f.write_bytes(b"y" * 10)
    out = quar.isolate(str(f), "Sig", None)
    quar.delete(out.quarantine_id)
    assert not list(quar.dir.glob("*.sqf"))
    assert hist.quarantine_item(out.quarantine_id)["status"] == "deleted"
    if os.name != "nt":   # crear enlaces simbólicos en Windows requiere privilegios
        link = tmp_path / "link"
        link.symlink_to(tmp_path / "x")
        with pytest.raises(QuarantineError):
            quar.isolate(str(link), "Sig", None)
    with pytest.raises(QuarantineError):
        quar.isolate("relativo.txt", "Sig", None)
