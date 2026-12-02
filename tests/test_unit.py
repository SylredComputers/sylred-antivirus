from __future__ import annotations

import json
import struct
import time
from pathlib import Path

import pytest

from sylredav.clamav.clamd_client import Verdict, parse_reply
from sylredav.clamav.dbinfo import installed_databases, read_header
from sylredav.ipc.protocol import ProtocolError, encode, parse_request, read_message
from sylredav.settings import Settings, SettingsStore
from sylredav.validation import ValidationError, is_within, validate_local_path


def test_parse_reply_variants():
    assert parse_reply("/a b: OK", "/a b").verdict is Verdict.CLEAN
    r = parse_reply("/x: y/z: Win.Test.EICAR_HDB-1 FOUND", "/x: y/z")
    assert r.verdict is Verdict.INFECTED and r.signature == "Win.Test.EICAR_HDB-1"
    r = parse_reply("/f: lstat() failed: No such file. ERROR", "/f")
    assert r.verdict is Verdict.ERROR and "lstat" in r.error
    assert parse_reply("garbage", "/g").verdict is Verdict.ERROR


def test_validation_rejects_dangerous_paths(tmp_path: Path):
    for bad in ("", "relative/path", "a\x00b", "line\nbreak", 123, None,
                "\\\\?\\C:\\x", "\\\\.\\PhysicalDrive0"):
        with pytest.raises(ValidationError):
            validate_local_path(bad)
    assert validate_local_path(str(tmp_path)) == tmp_path
    with pytest.raises(ValidationError):
        validate_local_path(str(tmp_path / "no-existe"))
    assert is_within(tmp_path / "a" / "b", tmp_path)
    assert not is_within(tmp_path.parent, tmp_path)


def test_settings_validation_and_persistence(tmp_path: Path):
    store = SettingsStore(tmp_path / "s.json")
    assert store.current.update_interval_hours == 4
    store.update({"update_interval_hours": 6, "exclusions": [str(tmp_path)]})
    assert SettingsStore(tmp_path / "s.json").current.update_interval_hours == 6
    for bad in ({"update_interval_hours": 0}, {"update_interval_hours": True},
                {"resident_action": "delete"}, {"exclusions": ["rel"]}, {"nope": 1}):
        with pytest.raises((ValueError, TypeError)):
            store.update(bad)
    (tmp_path / "bad.json").write_text("{corrupt")
    assert SettingsStore(tmp_path / "bad.json").current == Settings()


def test_cvd_header(tmp_path: Path):
    ts = int(time.time()) - 3600
    hdr = f"ClamAV-VDB:17 Nov 2026 06-00 +0000:27830:2071234:90:md5:dsig:raynman:{ts}"
    (tmp_path / "daily.cld").write_bytes(hdr.encode().ljust(512, b" ") + b"data")
    (tmp_path / "main.cvd").write_bytes(b"not a database")
    info = read_header(tmp_path / "daily.cld")
    assert info.version == 27830 and info.signatures == 2071234 and info.built
    dbs = installed_databases(tmp_path)
    assert list(dbs) == ["daily"]


def test_protocol_roundtrip_and_limits():
    data = encode({"cmd": "ping", "args": {"x": "ñ"}})
    buf = memoryview(data)
    pos = [0]

    def rd(n):
        chunk = bytes(buf[pos[0]:pos[0] + n])
        pos[0] += n
        return chunk

    assert parse_request(read_message(rd)) == ("ping", {"x": "ñ"})
    with pytest.raises(ProtocolError):
        read_message(lambda n: struct.pack("!I", 1 << 30))
    with pytest.raises(ProtocolError):
        parse_request({"cmd": 1})
    with pytest.raises(ProtocolError):
        parse_request({"cmd": "x", "args": [1]})
    assert json.loads(data[4:])["cmd"] == "ping"
