"""Supervisor del proceso clamd: arranque, comprobación de salud y reinicio automático.

ClamAV no ofrece en Windows un servicio con supervisión, reintentos, recarga y
control de duplicados; este módulo lo implementa dentro del servicio SylredAV.
"""
from __future__ import annotations

import logging
import os
import socket
import subprocess
import threading
import time

import psutil

from ..paths import AppPaths, ClamAVBinaries
from ..settings import SettingsStore
from ..winplat.security import KillOnCloseJob
from . import confgen
from .clamd_client import ClamdClient
from .dbinfo import has_any_database

log = logging.getLogger(__name__)

CREATE_NO_WINDOW = 0x08000000
LOAD_TIMEOUT_S = 600        # cargar ~10 M de firmas puede tardar en equipos lentos
BACKOFF = (5, 15, 30, 60, 120, 300)


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


class ClamdSupervisor:
    def __init__(self, paths: AppPaths, bins: ClamAVBinaries, settings: SettingsStore,
                 clamd_extra: dict[str, str] | None = None,
                 freshclam_extra: dict[str, str] | None = None,
                 custom_urls: list[str] | None = None, official_db: bool = True):
        self.paths, self.bins, self.settings = paths, bins, settings
        self._clamd_extra, self._fresh_extra = clamd_extra, freshclam_extra
        self._custom_urls, self._official = custom_urls, official_db
        self.port = settings.current.clamd_port
        self.state = "stopped"
        self.version: str | None = None
        self.last_error: str | None = None
        self.restarts = 0
        self._proc: subprocess.Popen | None = None
        self._job = KillOnCloseJob()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    # ---- API ---------------------------------------------------------------
    def client(self, timeout: float = 30.0) -> ClamdClient:
        return ClamdClient("127.0.0.1", self.port, timeout)

    def wait_ready(self, timeout: float) -> bool:
        return self._ready.wait(timeout)

    @property
    def ready(self) -> bool:
        return self._ready.is_set()

    def info(self) -> dict:
        return {"state": self.state, "version": self.version, "port": self.port,
                "pid": self._proc.pid if self._proc and self._proc.poll() is None else None,
                "restarts": self.restarts, "last_error": self.last_error}

    def write_configs(self) -> None:
        confgen.write_configs(self.paths, self.bins, self.settings.current, self.port,
                              self._clamd_extra, self._fresh_extra, self._custom_urls,
                              self._official)

    def start(self) -> None:
        self._kill_stale()
        self._choose_port()
        self.write_configs()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="clamd-supervisor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=20)
        self._terminate()
        self.state = "stopped"

    def restart(self, regenerate: bool = True) -> None:
        with self._lock:
            if regenerate:
                self.write_configs()
            self._terminate()
        self._wake.set()

    def reload_signatures(self) -> None:
        """Recarga firmas tras una actualización (sin cortar análisis en curso)."""
        if self.ready:
            try:
                self.client(10).reload()
                log.info("clamd: recarga de firmas solicitada")
            except Exception as exc:
                log.warning("No se pudo solicitar RELOAD a clamd: %s", exc)
        else:
            self._wake.set()

    def notify_database_changed(self) -> None:
        self._wake.set()

    # ---- interno -----------------------------------------------------------
    def _kill_stale(self) -> None:
        """Evita duplicados: termina clamd huérfanos de NUESTRA instalación."""
        if not self.bins.bundled:
            return
        target = os.path.normcase(str(self.bins.clamd.resolve()))
        for p in psutil.process_iter(["exe", "pid"]):
            try:
                if p.info["exe"] and os.path.normcase(p.info["exe"]) == target:
                    log.warning("Terminando clamd huérfano (PID %s)", p.pid)
                    p.terminate()
                    p.wait(10)
            except (psutil.Error, OSError):
                continue

    def _choose_port(self) -> None:
        wanted = self.settings.current.clamd_port
        for port in range(wanted, wanted + 20):
            if _port_free(port):
                if port != wanted:
                    log.warning("Puerto %s ocupado (¿otro ClamAV instalado?); se usa %s",
                                wanted, port)
                self.port = port
                return
        raise RuntimeError("No hay puertos locales libres para clamd")

    def _spawn(self) -> None:
        cmd = [str(self.bins.clamd), f"--config-file={self.paths.clamd_conf}"]
        kwargs: dict = {}
        if os.name == "nt":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        stderr_log = (self.paths.logs_dir / "clamd-stderr.log").open("ab")
        try:
            self._proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                          stdout=stderr_log, stderr=stderr_log,
                                          cwd=str(self.bins.clamd.parent), **kwargs)
        finally:
            stderr_log.close()
        self._job.assign(self._proc.pid)
        log.info("clamd iniciado (PID %s, puerto %s)", self._proc.pid, self.port)

    def _terminate(self) -> None:
        p = self._proc
        self._ready.clear()
        if p and p.poll() is None:
            try:
                self.client(5).shutdown()
                p.wait(15)
            except Exception as exc:
                log.debug("Parada ordenada de clamd no completada: %s", exc)
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
        self._proc = None

    def _sleep(self, seconds: float) -> None:
        self._wake.wait(seconds)
        self._wake.clear()

    def _loop(self) -> None:
        failures = 0
        started_at = 0.0
        last_version_check = 0.0
        while not self._stop.is_set():
            with self._lock:
                if not has_any_database(self.paths.db_dir):
                    self.state = "no_database"
                    self._ready.clear()
                    self._sleep(5)
                    continue
                if self._proc is None or self._proc.poll() is not None:
                    if self._proc is not None:
                        code = self._proc.returncode
                        self.last_error = f"clamd terminó inesperadamente (código {code})"
                        log.error(self.last_error)
                        self._proc = None
                        self._ready.clear()
                        failures += 1
                        self.restarts += 1
                        delay = BACKOFF[min(failures - 1, len(BACKOFF) - 1)]
                        self.state = "error"
                        log.info("Reintentando arrancar clamd en %s s", delay)
                        self._sleep(delay)
                        if self._stop.is_set():
                            break
                    try:
                        self._spawn()
                    except OSError as exc:
                        self.last_error = f"No se puede iniciar clamd: {exc}"
                        log.error(self.last_error)
                        self.state = "error"
                        self._sleep(30)
                        continue
                    self.state = "loading"
                    started_at = time.time()
            # Comprobación de salud
            if self.client().ping(3):
                if self.state != "running":
                    log.info("clamd listo (firmas cargadas en %.0f s)", time.time() - started_at)
                    failures = 0
                    self.last_error = None
                self.state = "running"
                self._ready.set()
                if time.time() - last_version_check > 60:
                    try:
                        self.version = self.client(5).version()
                    except Exception as exc:
                        log.debug("No se pudo leer la versión de clamd: %s", exc)
                    last_version_check = time.time()
                self._sleep(10)
            else:
                if self.state == "running":
                    log.warning("clamd no responde a PING")
                    self.state = "loading"
                    started_at = time.time()
                self._ready.clear()
                if time.time() - started_at > LOAD_TIMEOUT_S:
                    self.last_error = "clamd no responde; se reinicia"
                    log.error(self.last_error)
                    with self._lock:
                        self._terminate()
                    self.restarts += 1
                    continue
                self._sleep(2)
