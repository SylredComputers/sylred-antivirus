"""Actualización de firmas mediante FreshClam (ejecución puntual, sin demonio)."""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field

from ..paths import AppPaths, ClamAVBinaries
from .dbinfo import installed_databases

log = logging.getLogger(__name__)

EXIT_CODES = {
    0: "Firmas actualizadas correctamente",
    1: "Las firmas ya estaban actualizadas",
    40: "Opción desconocida",
    50: "No se puede acceder al directorio de firmas",
    51: "No se puede comprobar la suma de verificación",
    52: "Problema de conexión con los servidores de actualización",
    53: "No se puede eliminar un archivo de firmas",
    54: "Error de verificación de firma digital o MD5",
    55: "Error leyendo un archivo de firmas",
    56: "Error en el archivo de configuración",
    57: "No se puede crear un archivo nuevo de firmas",
    58: "No se puede descargar la base de datos del servidor",
    59: "Los servidores aún no están sincronizados (reintente más tarde)",
    60: "No se encuentra el usuario de ClamAV",
    61: "No se pueden reducir privilegios",
    62: "No se puede iniciar el registro de freshclam",
}

_UPDATED = re.compile(r"(\w+)\.c[lv]d (?:updated|database is up-to-date) \(version: (\d+)")
_COOLDOWN = re.compile(r"cool-down until (.+?)(?:\.|$)", re.I)

CREATE_NO_WINDOW = 0x08000000


@dataclass
class UpdateResult:
    success: bool
    updated: bool
    code: int
    message: str
    started: float
    finished: float
    versions: dict = field(default_factory=dict)
    output_tail: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _friendly_error(code: int, output: str) -> str:
    low = output.lower()
    if "cool-down" in low:
        m = _COOLDOWN.search(output)
        return ("El servidor de ClamAV ha limitado temporalmente las descargas "
                f"(cool-down{' hasta ' + m.group(1) if m else ''}). Se reintentará más tarde.")
    if "error code 429" in low:
        return "Demasiadas solicitudes al servidor de firmas (429). Se reintentará más tarde."
    if "error code 403" in low:
        return ("El servidor de firmas (CDN de ClamAV) ha bloqueado la conexión desde esta red "
                "(403). Pruebe otra red o un proxy.")
    if any(k in low for k in ("http get failed", "download failed", "can't connect",
                              "failed to find daily database", "could not resolve",
                              "connection timed out", "couldn't connect")):
        return ("No se pudo conectar con los servidores de actualización de ClamAV. "
                "Compruebe la conexión a Internet, el cortafuegos o el proxy.")
    if "certificate" in low or "signature verification" in low or "bad digital" in low:
        return EXIT_CODES[54]
    if "outdated" in low and "clamav" in low and code != 0:
        return "La versión del motor ClamAV es demasiado antigua: actualice la aplicación."
    return EXIT_CODES.get(code, f"freshclam terminó con código {code}")


class FreshclamRunner:
    def __init__(self, paths: AppPaths, bins: ClamAVBinaries, timeout_s: int = 1800):
        self.paths, self.bins, self.timeout_s = paths, bins, timeout_s
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None

    @property
    def running(self) -> bool:
        return self._lock.locked()

    def run(self) -> UpdateResult:
        if not self._lock.acquire(blocking=False):
            now = time.time()
            return UpdateResult(False, False, -1, "Ya hay una actualización en curso", now, now)
        try:
            return self._run()
        finally:
            self._lock.release()

    def cancel(self) -> None:
        p = self._proc
        if p and p.poll() is None:
            p.terminate()

    def _run(self) -> UpdateResult:
        started = time.time()
        before = {k: v.version for k, v in installed_databases(self.paths.db_dir).items()}
        cmd = [str(self.bins.freshclam), f"--config-file={self.paths.freshclam_conf}",
               "--stdout"]
        kwargs: dict = {}
        if os.name == "nt":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        log.info("Ejecutando freshclam")
        try:
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                cwd=str(self.bins.freshclam.parent), **kwargs)
            out_b, _ = self._proc.communicate(timeout=self.timeout_s)
            code = self._proc.returncode
        except subprocess.TimeoutExpired:
            self._proc.kill()
            out_b, _ = self._proc.communicate()
            code = -2
        except OSError as exc:
            now = time.time()
            return UpdateResult(False, False, -3, f"No se puede ejecutar freshclam: {exc}",
                                started, now)
        finally:
            self._proc = None
        output = out_b.decode("utf-8", errors="replace") if out_b else ""
        lines = [ln for ln in output.splitlines() if ln.strip()]
        after = installed_databases(self.paths.db_dir)
        versions = {k: v.to_dict() for k, v in after.items()}
        updated = any(before.get(k) != v.version for k, v in after.items())
        if code == -2:
            msg, ok = "La actualización superó el tiempo máximo", False
        elif code in (0, 1):
            ok = True
            msg = EXIT_CODES[0] if updated else EXIT_CODES[1]
        else:
            ok, msg = False, _friendly_error(code, output)
        for m in _UPDATED.finditer(output):
            log.info("Base %s versión %s", m.group(1), m.group(2))
        (log.info if ok else log.error)("freshclam: %s (código %s)", msg, code)
        return UpdateResult(ok, updated, code, msg, started, time.time(), versions, lines[-40:])


def check_servers(timeout: float = 10.0) -> dict:
    """Comprueba la conectividad con el CDN de ClamAV y la versión publicada por DNS."""
    result: dict = {"cdn_reachable": False, "cdn_status": None, "dns": None, "error": None}
    req = urllib.request.Request("https://database.clamav.net/",
                                 method="HEAD", headers={"User-Agent": "SylredAV-check"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 - URL https fija
            result["cdn_reachable"], result["cdn_status"] = True, r.status
    except urllib.error.HTTPError as exc:
        # Una respuesta HTTP (aunque sea 403/404) significa que el servidor responde
        result["cdn_reachable"], result["cdn_status"] = exc.code not in (403, 429), exc.code
        if exc.code in (403, 429):
            result["error"] = f"El CDN responde {exc.code}: acceso bloqueado o limitado"
    except (urllib.error.URLError, OSError) as exc:
        result["error"] = f"Sin conexión con database.clamav.net: {getattr(exc, 'reason', exc)}"
    result["dns"] = dns_version_info(timeout)
    return result


def dns_version_info(timeout: float = 10.0) -> dict | None:
    """Lee el registro TXT current.cvd.clamav.net (versión publicada de motor y firmas)."""
    txt = _query_txt("current.cvd.clamav.net", timeout)
    if not txt:
        return None
    f = txt.split(":")
    if len(f) < 8:
        return None
    try:
        return {"engine": f[0], "main": int(f[1]), "daily": int(f[2]),
                "published": int(f[3]), "bytecode": int(f[7])}
    except ValueError:
        return None


def _query_txt(name: str, timeout: float) -> str | None:
    kwargs: dict = {}
    if os.name == "nt":
        tool = shutil.which("nslookup")
        cmd = [tool, "-type=TXT", name] if tool else None
        kwargs["creationflags"] = CREATE_NO_WINDOW
    else:
        tool = shutil.which("dig")
        cmd = [tool, "+short", "TXT", name] if tool else None
    if not cmd:
        return None
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout, **kwargs).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r'"([\d.]+:\d+:\d+:\d+:[^"]+)"', out.decode("utf-8", errors="replace"))
    return m.group(1) if m else None
