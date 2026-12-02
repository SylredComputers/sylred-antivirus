"""Comprobación de versiones nuevas del motor ClamAV y del propio programa.

Solo AVISA: nunca descarga ni instala nada automáticamente. El enlace que se
ofrece al usuario se valida para que apunte únicamente a las Releases del
repositorio oficial en GitHub.
"""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.request

from .. import UPDATE_REPO, __version__
from ..clamav.freshclam import dns_version_info

log = logging.getLogger(__name__)

_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
_VER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def parse_version(text: str | None) -> tuple[int, int, int] | None:
    if not isinstance(text, str):
        return None
    m = _VER_RE.match(text.strip())
    return tuple(int(x) for x in m.groups()) if m else None  # type: ignore[return-value]


def engine_version_from_clamd(reply: str | None) -> str | None:
    """'ClamAV 1.5.5/27830/Mon Nov 17 ...' -> '1.5.5'"""
    if not reply:
        return None
    m = re.match(r"ClamAV (\d+\.\d+\.\d+)", reply)
    return m.group(1) if m else None


def latest_release(repo: str, timeout: float = 15.0) -> dict | None:
    """Última Release publicada en GitHub (sin autenticación, API pública)."""
    if not _REPO_RE.match(repo or ""):
        return None
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/latest",
        headers={"Accept": "application/vnd.github+json",
                 "User-Agent": f"SylredAV/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 - URL fija https
            data = json.loads(r.read(512 * 1024).decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log.info("No se pudo consultar la última versión publicada: %s", exc)
        return None
    tag = data.get("tag_name")
    url = data.get("html_url")
    if not parse_version(tag) or not isinstance(url, str) or \
            not url.startswith(f"https://github.com/{repo}/releases/"):
        log.warning("Respuesta de GitHub no válida o enlace no permitido: %r", url)
        return None
    return {"version": tag.lstrip("v"), "url": url}


def check(installed_engine: str | None, repo: str = UPDATE_REPO,
          current_app: str = __version__) -> dict:
    info: dict = {"checked": time.time(), "app_current": current_app,
                  "engine_installed": installed_engine, "engine_latest": None,
                  "engine_outdated": False, "app_latest": None, "app_url": None,
                  "app_outdated": False}
    dns = dns_version_info()
    if dns and parse_version(dns.get("engine")) and parse_version(installed_engine):
        info["engine_latest"] = dns["engine"]
        info["engine_outdated"] = parse_version(installed_engine) < parse_version(dns["engine"])
    if repo:
        rel = latest_release(repo)
        if rel:
            info["app_latest"], info["app_url"] = rel["version"], rel["url"]
            info["app_outdated"] = parse_version(current_app) < parse_version(rel["version"])
    return info
