"""Núcleo del antivirus: coordina motor, actualizaciones, análisis, cuarentena,
protección residente y eventos. Se ejecuta dentro del servicio de Windows."""
from __future__ import annotations

import logging
import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .. import __version__
from ..clamav.dbinfo import has_any_database, installed_databases, newest_build_time
from ..clamav.freshclam import FreshclamRunner, check_servers
from ..clamav.supervisor import ClamdSupervisor
from ..logsetup import tail
from ..paths import AppPaths, ClamAVBinaries, app_paths, locate_clamav
from ..settings import SettingsStore
from ..validation import ValidationError, require_int, validate_local_path
from ..winplat.security import harden_directory, list_drives
from .history import History
from .quarantine import Quarantine, QuarantineError
from .resident import ResidentMonitor
from .scanner import ScanJob
from . import versions
from .targets import ScanTarget, full_scan_targets, quick_scan_targets

log = logging.getLogger(__name__)

FAILED_UPDATE_RETRY_S = 30 * 60
VERSION_CHECK_INTERVAL_S = 12 * 3600


class CommandError(Exception):
    pass


class AccessDenied(CommandError):
    pass


@dataclass
class ClientIdentity:
    user: str
    is_admin: bool


@dataclass
class DevOptions:
    """Opciones solo para desarrollo y pruebas automatizadas."""
    clamd_extra: dict | None = None
    freshclam_extra: dict | None = None
    custom_urls: list | None = None
    official_db: bool = True
    auto_update: bool = True


class AntivirusCore:
    def __init__(self, paths: AppPaths | None = None, bins: ClamAVBinaries | None = None,
                 dev: DevOptions | None = None):
        self.paths = paths or app_paths()
        self.dev = dev or DevOptions()
        self._prepare_dirs()
        self.settings = SettingsStore(self.paths.settings_file)
        self.history = History(self.paths.history_db)
        self.bins = bins or locate_clamav()
        self.engine = ClamdSupervisor(self.paths, self.bins, self.settings,
                                      self.dev.clamd_extra, self.dev.freshclam_extra,
                                      self.dev.custom_urls, self.dev.official_db)
        self.updater = FreshclamRunner(self.paths, self.bins)
        self.quarantine = Quarantine(self.paths.quarantine_dir, self.paths.quarantine_key,
                                     self.history)
        self.quarantine.cleanup_partials()
        self._events: deque = deque(maxlen=500)
        self._event_id = 0
        self._ev_lock = threading.Lock()
        self._scan: ScanJob | None = None
        self._scan_lock = threading.Lock()
        self._stop = threading.Event()
        self._last_update_attempt = 0.0
        self._last_outdated_warning = 0.0
        self.version_info: dict | None = None
        self._last_version_check = 0.0
        self._version_lock = threading.Lock()
        self._update_thread: threading.Thread | None = None
        self.update_status: dict = {"running": False, "last": None}
        self.resident: ResidentMonitor | None = None
        self.started = time.time()
        self._commands = self._build_commands()

    # ------------------------------------------------------------ arranque
    def _prepare_dirs(self) -> None:
        self.paths.ensure()
        try:
            harden_directory(self.paths.root)
            harden_directory(self.paths.quarantine_dir)
        except Exception as exc:
            log.error("No se pudieron aplicar permisos a %s: %s", self.paths.root, exc)

    def start(self) -> None:
        log.info("Iniciando núcleo Sylred Antivirus %s", __version__)
        self.engine.start()
        threading.Thread(target=self._scheduler, name="update-scheduler", daemon=True).start()
        if self.settings.current.resident_enabled:
            self._start_resident()
        if not has_any_database(self.paths.db_dir):
            self.emit("warning", "Descargando firmas de virus por primera vez…")
            if self.dev.auto_update:
                self.run_update("inicial")

    def stop(self) -> None:
        log.info("Deteniendo núcleo")
        self._stop.set()
        with self._scan_lock:
            if self._scan and self._scan.state == "running":
                self._scan.cancel()
        if self._scan:
            self._scan.wait(15)
        self._stop_resident()
        self.updater.cancel()
        self.engine.stop()
        self.history.close()

    # ------------------------------------------------------------- eventos
    def emit(self, level: str, message: str, kind: str = "info", **data: Any) -> None:
        with self._ev_lock:
            self._event_id += 1
            self._events.append({"id": self._event_id, "time": time.time(), "level": level,
                                 "kind": kind, "message": message, "data": data})

    def events_since(self, last_id: int) -> list[dict]:
        with self._ev_lock:
            return [e for e in self._events if e["id"] > last_id]

    # ------------------------------------------------------ actualizaciones
    def signatures_age_hours(self) -> float | None:
        built = newest_build_time(self.paths.db_dir)
        last = self.history.last_update(success_only=True)
        ref = built.timestamp() if built else None
        if last:
            ref = max(ref or 0, last["finished"])
        return None if ref is None else (time.time() - ref) / 3600

    def run_update(self, trigger: str = "manual") -> bool:
        if self.updater.running or (self._update_thread and self._update_thread.is_alive()):
            return False

        def job() -> None:
            self.update_status["running"] = True
            self.emit("info", "Actualizando firmas de virus…", "update_started")
            self._last_update_attempt = time.time()
            try:
                res = self.updater.run()
                d = res.to_dict()
                self.history.add_update(d, trigger)
                self.update_status["last"] = d
                if res.success:
                    if res.updated:
                        self.engine.reload_signatures()
                    self.engine.notify_database_changed()
                    self.emit("success", res.message, "update_finished")
                else:
                    self.emit("error", f"Error de actualización: {res.message}", "update_failed")
            except Exception as exc:
                log.exception("Error en la actualización")
                self.emit("error", f"Error de actualización: {exc}", "update_failed")
            finally:
                self.update_status["running"] = False

        self._update_thread = threading.Thread(target=job, name="freshclam", daemon=True)
        self._update_thread.start()
        return True

    def _scheduler(self) -> None:
        # Pequeña espera inicial para no competir con la carga de firmas
        self._stop.wait(60)
        while not self._stop.is_set():
            s = self.settings.current
            last_ok = self.history.last_update(success_only=True)
            due = (not last_ok) or time.time() - last_ok["finished"] >= s.update_interval_hours * 3600
            retry_ok = time.time() - self._last_update_attempt >= FAILED_UPDATE_RETRY_S
            if self.dev.auto_update and due and retry_ok:
                self.run_update("programada")
            age = self.signatures_age_hours()
            if age is not None and age > s.outdated_after_hours and \
                    time.time() - self._last_outdated_warning > 12 * 3600:
                self._last_outdated_warning = time.time()
                self.emit("warning", f"Las firmas tienen {age:.0f} horas. Conéctese a "
                          "Internet para actualizarlas.", "signatures_outdated")
            if self.dev.auto_update and self.engine.version and \
                    time.time() - self._last_version_check >= VERSION_CHECK_INTERVAL_S:
                self.check_versions(notify=True)
            self._stop.wait(60)

    def check_versions(self, notify: bool = False) -> dict | None:
        """Compara ClamAV instalado con el publicado y el programa con GitHub Releases."""
        if not self._version_lock.acquire(blocking=False):
            return self.version_info
        try:
            self._last_version_check = time.time()
            prev = self.version_info or {}
            info = versions.check(versions.engine_version_from_clamd(self.engine.version))
            self.version_info = info
            if notify and info["app_outdated"] and info["app_latest"] != prev.get("app_latest"):
                self.emit("warning", f"Hay una versión nueva de Sylred Antivirus "
                          f"({info['app_latest']}). Descárguela desde el panel.",
                          "app_update", url=info["app_url"])
            elif notify and info["engine_outdated"] and not prev.get("engine_outdated"):
                self.emit("warning", f"El motor ClamAV {info['engine_installed']} tiene una "
                          f"versión más reciente ({info['engine_latest']}) con correcciones de "
                          "seguridad. Actualice Sylred Antivirus.", "engine_outdated")
            log.info("Versiones: %s", info)
            return info
        finally:
            self._version_lock.release()

    # ------------------------------------------------------------ análisis
    def _exclusions(self) -> list[Path]:
        return [Path(p) for p in self.settings.current.exclusions] + [self.paths.root]

    def _workers(self) -> int:
        w = self.settings.current.scan_workers
        return w or max(2, min(6, (os.cpu_count() or 2) // 2))

    def start_scan(self, kind: str, paths: list[str] | None = None,
                   requested_by: str = "usuario") -> dict:
        if not self.engine.ready:
            raise CommandError("El motor antivirus todavía no está listo "
                               f"(estado: {self.engine.state})")
        estimated = 0
        if kind == "quick":
            targets = quick_scan_targets()
        elif kind == "full":
            targets, estimated = full_scan_targets(include_removable=False)
        elif kind in ("custom", "drive"):
            if not isinstance(paths, list) or not 1 <= len(paths) <= 100:
                raise CommandError("Indique entre 1 y 100 rutas")
            try:
                targets = [ScanTarget(str(validate_local_path(p))) for p in paths]
            except ValidationError as exc:
                raise CommandError(str(exc)) from exc
        else:
            raise CommandError("Tipo de análisis desconocido")
        if not targets:
            raise CommandError("No hay nada que analizar")

        s = self.settings.current
        with self._scan_lock:
            if self._scan and self._scan.state == "running":
                raise CommandError("Ya hay un análisis en curso")
            job = ScanJob(kind=kind, targets=targets,
                          client_factory=lambda: self.engine.client(180),
                          is_engine_ready=self.engine.wait_ready,
                          on_threat=self._on_scan_threat,
                          exclusions=self._exclusions(),
                          max_file_size=s.max_file_size_mb * 1024 * 1024,
                          workers=self._workers(), estimated_bytes=estimated)
            job.scan_id = self.history.scan_started(kind, [t.path for t in targets])
            job.on_finished = self._on_scan_finished
            self._scan = job
            job.start()
        log.info("Análisis %s iniciado por %s (%d objetivos)", kind, requested_by, len(targets))
        self.emit("info", f"Análisis {_kind_es(kind)} iniciado", "scan_started", scan_id=job.scan_id)
        return job.status()

    def _on_scan_threat(self, path: str, signature: str, job: ScanJob) -> int:
        tid = self.history.add_threat(path, signature, "scan", job.scan_id)
        self.emit("danger", f"Amenaza detectada: {signature}", "threat", path=path,
                  signature=signature, threat_id=tid)
        return tid

    def _on_scan_finished(self, job: ScanJob) -> None:
        s = job.stats
        if job.scan_id:
            self.history.scan_finished(job.scan_id, job.state, s.files, s.threats, s.errors,
                                       job.message)
        level = "danger" if s.threats else ("success" if job.state == "completed" else "warning")
        self.emit(level, f"Análisis {_kind_es(job.kind)} {_state_es(job.state)}: "
                  f"{s.files} archivos, {s.threats} amenazas", "scan_finished",
                  scan_id=job.scan_id, threats=s.threats)

    def cancel_scan(self) -> bool:
        with self._scan_lock:
            if self._scan and self._scan.state == "running":
                self._scan.cancel()
                return True
        return False

    # ----------------------------------------------------------- residente
    def _start_resident(self) -> None:
        if self.resident and self.resident.running:
            return
        s = self.settings.current
        self.resident = ResidentMonitor(
            client_factory=lambda: self.engine.client(120),
            engine_ready=lambda: self.engine.ready,
            on_detect=self._on_resident_detect,
            on_event=lambda kind, d: self.emit("info", f"Unidad conectada: {d.get('root')}",
                                               kind, drive=d),
            excluded_roots=self._exclusions(),
            max_file_size=s.max_file_size_mb * 1024 * 1024,
            extra_paths=s.resident_extra_paths,
            on_removable=self._on_removable)
        try:
            self.resident.start()
        except Exception as exc:
            log.exception("No se pudo iniciar la protección residente")
            self.emit("error", f"No se pudo iniciar la protección residente: {exc}")

    def _stop_resident(self) -> None:
        if self.resident:
            self.resident.stop()
            self.resident = None

    def _on_resident_detect(self, path: str, signature: str) -> None:
        tid = self.history.add_threat(path, signature, "resident")
        if self.settings.current.resident_action == "quarantine":
            try:
                out = self.quarantine.isolate(path, signature, tid)
                extra = "" if out.original_removed else \
                    " (se eliminará al reiniciar)" if out.pending_reboot else \
                    " (no se pudo eliminar el original)"
                self.emit("danger", f"Amenaza {signature} bloqueada y enviada a cuarentena"
                          f"{extra}", "threat", path=path, signature=signature,
                          threat_id=tid, action="quarantined")
                return
            except QuarantineError as exc:
                log.error("No se pudo poner en cuarentena %s: %s", path, exc)
        self.emit("danger", f"Amenaza detectada en tiempo real: {signature}", "threat",
                  path=path, signature=signature, threat_id=tid, action="detected")

    def _on_removable(self, drive: dict) -> None:
        if self.settings.current.scan_removable_on_insert:
            try:
                self.start_scan("drive", [drive["root"]], requested_by="USB")
            except CommandError as exc:
                log.info("No se analiza la unidad %s: %s", drive["root"], exc)

    # -------------------------------------------------------------- estado
    def status(self) -> dict:
        s = self.settings.current
        dbs = {k: v.to_dict() for k, v in installed_databases(self.paths.db_dir).items()}
        age = self.signatures_age_hours()
        counts = self.history.threat_counts()
        engine = self.engine.info()
        resident = self.resident.status() if self.resident else {"running": False}
        issues = []
        if engine["state"] != "running":
            issues.append(("danger", {"no_database": "No hay firmas de virus instaladas",
                                      "loading": "El motor está cargando las firmas",
                                      "error": "El motor antivirus no funciona"}.get(
                engine["state"], "El motor antivirus no está activo")))
        elif not {"main", "daily"} <= set(dbs):
            issues.append(("danger", "Faltan las firmas oficiales de ClamAV"))
        if counts["active"]:
            issues.append(("danger", f"{counts['active']} amenaza(s) pendiente(s) de revisar"))
        if age is not None and age > s.outdated_after_hours:
            issues.append(("warning", "Las firmas de virus están desactualizadas"))
        if not resident.get("running"):
            issues.append(("warning", "La protección residente está desactivada"))
        vi = self.version_info or {}
        if vi.get("app_outdated"):
            issues.append(("warning", f"Hay una versión nueva de Sylred Antivirus ({vi['app_latest']})"))
        elif vi.get("engine_outdated"):
            issues.append(("warning", f"El motor ClamAV {vi['engine_installed']} está "
                                      f"desactualizado (disponible {vi['engine_latest']})"))
        if engine["state"] == "loading" and len(issues) == 1:
            level = "warning"
        elif any(l == "danger" for l, _ in issues):
            level = "danger"
        elif issues:
            level = "warning"
        else:
            level = "protected"
        last_ok = self.history.last_update(success_only=True)
        return {
            "version": __version__, "service_uptime": time.time() - self.started,
            "protection": {"level": level, "issues": [m for _, m in issues]},
            "engine": engine, "databases": dbs, "signatures_age_hours": age,
            "last_update": last_ok, "last_update_attempt": self.history.last_update(),
            "update_running": self.update_status["running"],
            "threats": counts, "last_scan": self.history.last_scan(),
            "scan": self._scan.status() if self._scan else None,
            "resident": resident, "quarantine_count": len(self.history.quarantine_items()),
            "update_interval_hours": s.update_interval_hours,
            "outdated_after_hours": s.outdated_after_hours,
            "versions": self.version_info,
        }

    # -------------------------------------------------------------- comandos
    def _build_commands(self) -> dict[str, tuple[Callable[[dict], Any], bool]]:
        def threat_id(a: dict) -> int:
            return require_int(a.get("id"), "id")

        def q_threat(a: dict) -> dict:
            t = self.history.threat(threat_id(a))
            if not t or t["status"] != "detected":
                raise CommandError("La amenaza no existe o ya fue gestionada")
            if not os.path.exists(t["path"]):
                self.history.set_threat_status(t["id"], "missing")
                raise CommandError("El archivo ya no existe")
            try:
                out = self.quarantine.isolate(t["path"], t["signature"], t["id"])
            except QuarantineError as exc:
                raise CommandError(str(exc)) from exc
            self.emit("success", f"{t['signature']} enviado a cuarentena", "quarantined")
            return out.__dict__

        def delete_threat(a: dict) -> dict:
            out = q_threat(a)
            self.quarantine.delete(out["quarantine_id"])
            return {"deleted": True, **out}

        def ignore_threat(a: dict) -> bool:
            t = self.history.threat(threat_id(a))
            if not t or t["status"] != "detected":
                raise CommandError("La amenaza no existe o ya fue gestionada")
            self.history.set_threat_status(t["id"], "ignored")
            log.warning("Amenaza ignorada por un administrador: %s", t["path"])
            return True

        def q_restore(a: dict) -> dict:
            try:
                return {"path": self.quarantine.restore(require_int(a.get("id"), "id"))}
            except QuarantineError as exc:
                raise CommandError(str(exc)) from exc

        def q_delete(a: dict) -> bool:
            try:
                self.quarantine.delete(require_int(a.get("id"), "id"))
            except QuarantineError as exc:
                raise CommandError(str(exc)) from exc
            return True

        def settings_set(a: dict) -> dict:
            changes = a.get("changes")
            if not isinstance(changes, dict):
                raise CommandError("Cambios no válidos")
            old = self.settings.current
            try:
                new = self.settings.update(changes)
            except (ValueError, TypeError) as exc:
                raise CommandError(str(exc)) from exc
            engine_keys = ("max_file_size_mb", "scan_archives", "clamd_port")
            if any(getattr(old, k) != getattr(new, k) for k in engine_keys):
                self.engine.restart()
            elif (old.proxy_host, old.proxy_port) != (new.proxy_host, new.proxy_port):
                self.engine.write_configs()
            if old.resident_enabled != new.resident_enabled or \
                    old.resident_extra_paths != new.resident_extra_paths or \
                    old.exclusions != new.exclusions:
                self._stop_resident()
                if new.resident_enabled:
                    self._start_resident()
            log.info("Configuración modificada: %s", sorted(changes))
            return new.to_dict()

        def logs(a: dict) -> list[str]:
            names = {"service": "service.log", "clamd": "clamd.log", "freshclam": "freshclam.log"}
            name = a.get("name", "service")
            if name not in names:
                raise CommandError("Registro desconocido")
            lines = a.get("lines", 400)
            return tail(self.paths.logs_dir / names[name],
                        require_int(lines, "lines", 1, 5000))

        return {
            "ping": (lambda a: "pong", False),
            "status": (lambda a: self.status(), False),
            "scan.start": (lambda a: self.start_scan(a.get("kind", ""), a.get("paths")), False),
            "scan.cancel": (lambda a: self.cancel_scan(), False),
            "scan.status": (lambda a: self._scan.status() if self._scan else None, False),
            "update.run": (lambda a: self.run_update("manual"), False),
            "update.status": (lambda a: self.update_status, False),
            "update.check_servers": (lambda a: check_servers(), False),
            "update.check_versions": (lambda a: self.check_versions(), False),
            "threats.list": (lambda a: self.history.threats(bool(a.get("active_only"))), False),
            "threats.quarantine": (q_threat, False),
            "threats.delete": (delete_threat, True),
            "threats.ignore": (ignore_threat, True),
            "quarantine.list": (lambda a: self.history.quarantine_items(), False),
            "quarantine.restore": (q_restore, True),
            "quarantine.delete": (q_delete, True),
            "settings.get": (lambda a: self.settings.current.to_dict(), False),
            "settings.set": (settings_set, True),
            "events.since": (lambda a: self.events_since(
                require_int(a.get("id", 0), "id", 0)), False),
            "history.scans": (lambda a: self.history.scans(), False),
            "history.updates": (lambda a: self.history.updates(), False),
            "drives.list": (lambda a: list_drives(), False),
            "logs.tail": (logs, False),
            "engine.restart": (lambda a: self.engine.restart() or True, True),
        }

    def handle(self, cmd: str, args: dict, who: ClientIdentity) -> Any:
        entry = self._commands.get(cmd)
        if not entry:
            raise CommandError(f"Comando desconocido: {cmd}")
        fn, needs_admin = entry
        if needs_admin and not who.is_admin:
            log.warning("Acceso denegado a '%s' para %s", cmd, who.user)
            raise AccessDenied("Esta operación requiere permisos de administrador")
        if needs_admin:
            log.info("Operación privilegiada '%s' autorizada para %s", cmd, who.user)
        return fn(args if isinstance(args, dict) else {})


def _kind_es(kind: str) -> str:
    return {"quick": "rápido", "full": "completo", "custom": "personalizado",
            "drive": "de unidad"}.get(kind, kind)


def _state_es(state: str) -> str:
    return {"completed": "finalizado", "cancelled": "detenido", "failed": "fallido"}.get(state, state)
