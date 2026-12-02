"""Aviso de versiones nuevas: comparación y validación del enlace de descarga."""
from __future__ import annotations

import io
import json

from sylredav.core import versions


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_github(tag, url):
    def opener(req, timeout=0):
        assert req.full_url == "https://api.github.com/repos/sylred/sylred-antivirus/releases/latest"
        return _Resp(json.dumps({"tag_name": tag, "html_url": url}).encode())
    return opener


def test_parse_versions():
    assert versions.parse_version("v1.2.10") == (1, 2, 10)
    assert versions.parse_version("1.5.5") > versions.parse_version("1.5.4")
    assert versions.parse_version("1.5") is None and versions.parse_version(None) is None
    assert versions.engine_version_from_clamd("ClamAV 1.5.5/27830/Mon Nov 17") == "1.5.5"
    assert versions.engine_version_from_clamd("basura") is None


def test_detects_outdated_engine_and_app(monkeypatch):
    monkeypatch.setattr(versions, "dns_version_info",
                        lambda *a: {"engine": "1.5.5", "main": 62, "daily": 27830})
    url = "https://github.com/sylred/sylred-antivirus/releases/tag/v1.1.0"
    monkeypatch.setattr(versions.urllib.request, "urlopen", _fake_github("v1.1.0", url))
    info = versions.check("1.5.4", repo="sylred/sylred-antivirus", current_app="1.0.1")
    assert info["engine_outdated"] and info["engine_latest"] == "1.5.5"
    assert info["app_outdated"] and info["app_latest"] == "1.1.0" and info["app_url"] == url


def test_up_to_date_and_without_repo(monkeypatch):
    monkeypatch.setattr(versions, "dns_version_info", lambda *a: {"engine": "1.5.5"})
    info = versions.check("1.5.5", repo="", current_app="1.0.1")
    assert not info["engine_outdated"] and not info["app_outdated"] and info["app_url"] is None


def test_rejects_foreign_download_links(monkeypatch):
    monkeypatch.setattr(versions, "dns_version_info", lambda *a: None)
    monkeypatch.setattr(versions.urllib.request, "urlopen",
                        _fake_github("v9.9.9", "https://evil.example/malware.exe"))
    info = versions.check("1.5.5", repo="sylred/sylred-antivirus", current_app="1.0.1")
    assert info["app_url"] is None and not info["app_outdated"]
    assert versions.latest_release("../../etc") is None
