"""Motor de análisis: recorre archivos y los envía a clamd con varios hilos."""
from __future__ import annotations

import logging
import os
import queue
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..clamav.clamd_client import ClamdClient, ClamdError, ScanResult, Verdict
from ..validation import is_within
from .targets import RISKY_EXT, SKIP_DIR_NAMES, SKIP_DIR_SUFFIXES, SKIP_ROOT_FILES, ScanTarget

log = logging.getLogger(__name__)

# Atributos de archivos en la nube (OneDrive...) no descargados: abrirlos los descargaría
_ATTR_OFFLINE = 0x1000
_ATTR_RECALL_ON_OPEN = 0x40000
_ATTR_RECALL_ON_DATA_ACCESS = 0x400000
_CLOUD_MASK = _ATTR_OFFLINE | _ATTR_RECALL_ON_OPEN | _ATTR_RECALL_ON_DATA_ACCESS

_SENTINEL = None


@dataclass
class ScanStats:
    files: int = 0
    bytes: int = 0
    threats: int = 0
    errors: int = 0
    skipped: int = 0
    discovered: int = 0
    discovered_bytes: int = 0
    enumeration_done: bool = False
    current: str = ""


@dataclass
class ThreatHit:
    threat_id: int
    path: str
    signature: str
    time: float


@dataclass
class ScanJob:
    kind: str
    targets: list[ScanTarget]
    client_factory: Callable[[], ClamdClient]
    is_engine_ready: Callable[[float], bool]
    on_threat: Callable[[str, str, "ScanJob"], int]
    exclusions: list[Path] = field(default_factory=list)
    max_file_size: int = 200 * 1024 * 1024
    workers: int = 4
    estimated_bytes: int = 0
    scan_id: int | None = None

    def __post_init__(self) -> None:
        self.stats = ScanStats()
        self.state = "queued"
        self.message: str | None = None
        self.hits: list[ThreatHit] = []
        self.started = 0.0
        self.finished: float | None = None
        self._cancel = threading.Event()
        self._lock = threading.Lock()
        self._queue: queue.Queue = queue.Queue(maxsize=20_000)
        self._threads: list[threading.Thread] = []
        self._done = threading.Event()
        self.on_finished: Callable[["ScanJob"], None] | None = None

    # ------------------------------------------------------------- control
    def start(self) -> None:
        self.started = time.time()
        self.state = "running"
        producer = threading.Thread(target=self._produce, name=f"scan-enum-{self.kind}",
                                    daemon=True)
        self._threads = [producer] + [
            threading.Thread(target=self._work, name=f"scan-worker-{i}", daemon=True)
            for i in range(max(1, self.workers))]
        for t in self._threads:
            t.start()
        threading.Thread(target=self._supervise, name="scan-supervisor", daemon=True).start()

    def cancel(self) -> None:
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        return self._done.wait(timeout)

    def status(self) -> dict:
        s = self.stats
        elapsed = (self.finished or time.time()) - self.started if self.started else 0
        progress = None
        if self.state != "running":
            progress = 1.0 if self.state == "completed" else None
        elif s.enumeration_done and s.discovered:
            progress = min(1.0, s.files / s.discovered)
        elif self.estimated_bytes:
            progress = min(0.99, s.bytes / self.estimated_bytes)
        with self._lock:
            hits = [h.__dict__.copy() for h in self.hits[-200:]]
        return {"id": self.scan_id, "kind": self.kind, "state": self.state,
                "message": self.message, "files": s.files, "bytes": s.bytes,
                "threats": s.threats, "errors": s.errors, "skipped": s.skipped,
                "discovered": s.discovered, "enumeration_done": s.enumeration_done,
                "current": s.current, "elapsed": elapsed, "progress": progress,
                "started": self.started, "finished": self.finished, "hits": hits,
                "targets": [t.path for t in self.targets]}

    # -------------------------------------------------------------- interno
    def _excluded(self, p: str) -> bool:
        return any(is_within(Path(p), ex) for ex in self.exclusions)

    def _accept_file(self, path: str, st: os.stat_result, risky_only: bool) -> bool:
        if not stat.S_ISREG(st.st_mode):
            return False
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _CLOUD_MASK:
            self.stats.skipped += 1
            return False
        if st.st_size == 0:
            return False
        if st.st_size > self.max_file_size:
            self.stats.skipped += 1
            return False
        if risky_only and os.path.splitext(path)[1].lower() not in RISKY_EXT:
            return False
        return True

    def _put(self, path: str, size: int) -> bool:
        while not self._cancel.is_set():
            try:
                self._queue.put(path, timeout=0.5)
                self.stats.discovered += 1
                self.stats.discovered_bytes += size
                return True
            except queue.Full:
                continue
        return False

    def _walk(self, root: str, risky_only: bool) -> None:
        stack = [root]
        while stack and not self._cancel.is_set():
            d = stack.pop()
            if self._excluded(d):
                continue
            norm = os.path.normcase(d.rstrip("\\/"))
            if norm.endswith(SKIP_DIR_SUFFIXES):
                continue
            try:
                with os.scandir(d) as it:
                    entries = list(it)
            except OSError:
                self.stats.skipped += 1
                continue
            is_root = os.path.dirname(d) == d
            for e in entries:
                if self._cancel.is_set():
                    return
                try:
                    # Uniones y enlaces simbólicos: no se siguen (evita bucles y duplicados)
                    if e.is_symlink() or (hasattr(e, "is_junction") and e.is_junction()):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if e.name.lower() not in SKIP_DIR_NAMES:
                            stack.append(e.path)
                        continue
                    if is_root and e.name.lower() in SKIP_ROOT_FILES:
                        continue
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    self.stats.skipped += 1
                    continue
                if self._excluded(e.path):
                    continue
                if self._accept_file(e.path, st, risky_only):
                    if not self._put(e.path, st.st_size):
                        return

    def _produce(self) -> None:
        try:
            for t in self.targets:
                if self._cancel.is_set():
                    break
                p = t.path
                try:
                    st = os.stat(p, follow_symlinks=False)
                except OSError:
                    self.stats.skipped += 1
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if t.recursive:
                        self._walk(p, t.risky_only)
                elif not self._excluded(p) and self._accept_file(p, st, t.risky_only):
                    self._put(p, st.st_size)
        except Exception:
            log.exception("Error enumerando archivos")
        finally:
            self.stats.enumeration_done = True
            for _ in range(len(self._threads)):
                self._queue.put(_SENTINEL)

    def _work(self) -> None:
        session = None
        try:
            while True:
                path = self._queue.get()
                if path is _SENTINEL:
                    break
                if self._cancel.is_set():
                    continue
                self.stats.current = path
                result = None
                for attempt in range(3):
                    try:
                        if session is None:
                            session = self.client_factory().session()
                        result = session.scan(Path(path))
                        break
                    except ClamdError as exc:
                        if session:
                            session.close()
                        session = None
                        log.warning("Conexión con clamd perdida (%s); esperando motor", exc)
                        if not self.is_engine_ready(60):
                            if attempt == 2:
                                self.message = "El motor ClamAV dejó de responder"
                                self._cancel.set()
                if result:
                    self._handle(result)
        finally:
            if session:
                session.close()

    def _handle(self, r: ScanResult) -> None:
        try:
            size = os.path.getsize(r.path)
        except OSError:
            size = 0
        with self._lock:
            self.stats.files += 1
            self.stats.bytes += size
        if r.verdict is Verdict.INFECTED:
            sig = r.signature or "Desconocida"
            log.warning("AMENAZA: %s -> %s", r.path, sig)
            try:
                tid = self.on_threat(r.path, sig, self)
            except Exception:
                log.exception("Error registrando la amenaza")
                tid = 0
            with self._lock:
                self.stats.threats += 1
                self.hits.append(ThreatHit(tid, r.path, sig, time.time()))
        elif r.verdict is Verdict.ERROR:
            with self._lock:
                self.stats.errors += 1
            log.debug("Error analizando %s: %s", r.path, r.error)

    def _supervise(self) -> None:
        for t in self._threads:
            t.join()
        self.finished = time.time()
        if self._cancel.is_set():
            self.state = "failed" if self.message else "cancelled"
            self.message = self.message or "Análisis detenido por el usuario"
        else:
            self.state = "completed"
            self.message = (f"{self.stats.files} archivos analizados, "
                            f"{self.stats.threats} amenazas")
        self.stats.current = ""
        log.info("Análisis %s %s: %s", self.kind, self.state, self.message)
        try:
            if self.on_finished:
                self.on_finished(self)
        finally:
            self._done.set()
