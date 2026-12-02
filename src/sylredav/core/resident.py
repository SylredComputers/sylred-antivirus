"""Protección residente (vigilancia de carpetas) basada en ReadDirectoryChangesW.

IMPORTANTE — alcance real de este módulo:
  * Detecta archivos NUEVOS o MODIFICADOS en las carpetas vigiladas y los analiza
    con ClamAV en cuanto terminan de escribirse (normalmente < 2-3 s).
  * NO bloquea la apertura ni la ejecución de un archivo (no es "on-access").
    Eso requiere un minifiltro del kernel (ver docs/PROTECCION_RESIDENTE.md).
  * Solo cubre las carpetas configuradas (descargas, escritorio, documentos,
    temporales, inicio automático, unidades USB y las que añada el usuario).
"""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from ..clamav.clamd_client import ClamdClient, ClamdError, Verdict
from ..validation import is_within
from ..winplat import IS_WINDOWS
from ..winplat.security import list_drives
from .targets import user_profiles

log = logging.getLogger(__name__)

PARTIAL_EXT = {".crdownload", ".part", ".partial", ".download", ".opdownload", ".!ut",
               ".sqf", ".restoring"}
QUIET_SECONDS = 2.0
MAX_PENDING = 20_000


def default_watch_paths() -> list[Path]:
    paths: list[Path] = []
    if IS_WINDOWS:
        windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        progdata = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        paths += [windir / "Temp", progdata / r"Microsoft\Windows\Start Menu\Programs\Startup"]
        for prof in user_profiles():
            paths += [prof / "Downloads", prof / "Desktop", prof / "Documents",
                      prof / r"AppData\Local\Temp",
                      prof / r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"]
    else:
        home = Path.home()
        paths += [home / "Downloads", home / "Desktop", Path("/tmp")]  # nosec B108 - solo Linux (desarrollo)
    return [p for p in paths if p.is_dir()]


class _Handler(FileSystemEventHandler):
    def __init__(self, monitor: "ResidentMonitor"):
        self.m = monitor

    def on_created(self, e: FileSystemEvent) -> None:
        if not e.is_directory:
            self.m.enqueue(e.src_path)

    def on_modified(self, e: FileSystemEvent) -> None:
        if not e.is_directory:
            self.m.enqueue(e.src_path)

    def on_moved(self, e: FileSystemEvent) -> None:
        if not e.is_directory:
            self.m.enqueue(e.dest_path)


class ResidentMonitor:
    def __init__(self, client_factory: Callable[[], ClamdClient],
                 engine_ready: Callable[[], bool],
                 on_detect: Callable[[str, str], None],
                 on_event: Callable[[str, dict], None],
                 excluded_roots: list[Path], max_file_size: int,
                 extra_paths: list[str] | None = None,
                 on_removable: Callable[[dict], None] | None = None):
        self.client_factory = client_factory
        self.engine_ready = engine_ready
        self.on_detect = on_detect
        self.on_event = on_event
        self.excluded = list(excluded_roots)
        self.max_file_size = max_file_size
        self.extra_paths = [Path(p) for p in extra_paths or []]
        self.on_removable = on_removable
        self._pending: dict[str, float] = {}
        self._pending_lock = threading.Lock()
        self._recent: OrderedDict[str, tuple[int, float]] = OrderedDict()
        self._observer = None
        self._watches: dict[str, object] = {}
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.files_scanned = 0
        self.threats = 0
        self.dropped = 0
        self.last_detection: dict | None = None
        self.running = False
        self._known_drives: set[str] = set()

    # --------------------------------------------------------------- control
    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._observer = Observer()
        handler = _Handler(self)
        for p in default_watch_paths() + [x for x in self.extra_paths if x.is_dir()]:
            self._add_watch(p, handler)
        self._observer.start()
        self._known_drives = {d["root"] for d in list_drives()
                              if d["type"] == "removable" and d["ready"]}
        for root in self._known_drives:
            self._add_watch(Path(root), handler)
        self._threads = [
            threading.Thread(target=self._scan_loop, name="resident-scan", daemon=True),
            threading.Thread(target=self._drive_loop, args=(handler,), name="resident-drives",
                             daemon=True)]
        for t in self._threads:
            t.start()
        self.running = True
        log.info("Protección residente activa en %d carpetas", len(self._watches))

    def stop(self) -> None:
        if not self.running:
            return
        self._stop.set()
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=10)
        for t in self._threads:
            t.join(timeout=10)
        self._watches.clear()
        self.running = False
        log.info("Protección residente detenida")

    def status(self) -> dict:
        return {"running": self.running, "watched": sorted(self._watches),
                "files_scanned": self.files_scanned, "threats": self.threats,
                "pending": len(self._pending), "dropped": self.dropped,
                "last_detection": self.last_detection,
                "mode": "folder-monitor"}

    # ---------------------------------------------------------------- eventos
    def _add_watch(self, path: Path, handler: FileSystemEventHandler) -> None:
        key = str(path)
        if key in self._watches or not self._observer:
            return
        try:
            self._watches[key] = self._observer.schedule(handler, key, recursive=True)
        except (OSError, RuntimeError) as exc:
            log.warning("No se puede vigilar %s: %s", path, exc)

    def enqueue(self, path: str) -> None:
        ext = os.path.splitext(path)[1].lower()
        if ext in PARTIAL_EXT:
            return
        p = Path(path)
        if any(is_within(p, ex) for ex in self.excluded):
            return
        with self._pending_lock:
            if len(self._pending) >= MAX_PENDING and path not in self._pending:
                self.dropped += 1
                return
            self._pending[path] = time.monotonic()

    def _take_ready(self) -> list[str]:
        now = time.monotonic()
        with self._pending_lock:
            ready = [p for p, t in self._pending.items() if now - t >= QUIET_SECONDS]
            for p in ready:
                del self._pending[p]
        return ready

    def _scan_loop(self) -> None:
        session = None
        while not self._stop.is_set():
            batch = self._take_ready()
            if not batch:
                self._stop.wait(0.5)
                continue
            if not self.engine_ready():
                # Motor no disponible: se reencolan y se espera
                with self._pending_lock:
                    for p in batch:
                        self._pending.setdefault(p, time.monotonic())
                self._stop.wait(5)
                continue
            for path in batch:
                if self._stop.is_set():
                    break
                try:
                    st = os.stat(path)
                except OSError:
                    continue  # ya no existe
                if st.st_size == 0 or st.st_size > self.max_file_size:
                    continue
                sig = (st.st_size, st.st_mtime)
                if self._recent.get(path) == sig:
                    continue  # mismo contenido ya analizado
                try:
                    if session is None:
                        session = self.client_factory().session()
                    result = session.scan(Path(path))
                except ClamdError as exc:
                    log.warning("Residente: error de motor (%s)", exc)
                    if session:
                        session.close()
                    session = None
                    self.enqueue(path)
                    continue
                if result.verdict is Verdict.ERROR and result.error and \
                        "Permission" in result.error:
                    self.enqueue(path)   # archivo aún bloqueado por quien lo escribe
                    continue
                self._recent[path] = sig
                self._recent.move_to_end(path)
                while len(self._recent) > 5000:
                    self._recent.popitem(last=False)
                self.files_scanned += 1
                if result.verdict is Verdict.INFECTED:
                    self.threats += 1
                    self.last_detection = {"path": path, "signature": result.signature,
                                           "time": time.time()}
                    log.warning("RESIDENTE: amenaza %s en %s", result.signature, path)
                    try:
                        self.on_detect(path, result.signature or "Desconocida")
                    except Exception:
                        log.exception("Error gestionando detección residente")
        if session:
            session.close()

    def _drive_loop(self, handler: FileSystemEventHandler) -> None:
        while not self._stop.wait(5):
            try:
                current = {d["root"]: d for d in list_drives()
                           if d["type"] == "removable" and d["ready"]}
            except Exception as exc:
                log.debug("No se pudieron enumerar las unidades: %s", exc)
                continue
            for root in set(current) - self._known_drives:
                log.info("Unidad extraíble conectada: %s", root)
                self._add_watch(Path(root), handler)
                self.on_event("removable_inserted", current[root])
                if self.on_removable:
                    self.on_removable(current[root])
            for root in self._known_drives - set(current):
                w = self._watches.pop(root, None)
                if w is not None and self._observer:
                    try:
                        self._observer.unschedule(w)
                    except Exception as exc:
                        log.debug("No se pudo dejar de vigilar %s: %s", root, exc)
            self._known_drives = set(current)
