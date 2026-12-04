"""Ventana principal, bandeja del sistema y notificaciones."""
from __future__ import annotations

import logging
from typing import Callable

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent
from PySide6.QtWidgets import (QApplication, QButtonGroup, QHBoxLayout, QLabel, QMainWindow,
                               QMenu, QPushButton, QStackedWidget, QSystemTrayIcon, QVBoxLayout,
                               QWidget)

from .. import APP_NAME, __version__
from . import icons
from .bridge import Bridge, Poller
from .elevation import ADMIN_CANCELLED, run_admin_action, run_service_control
from .pages import (DashboardPage, HistoryPage, LogsPage, ProtectionPage, QuarantinePage,
                    ScanPage, SettingsPage, ThreatsPage, UpdatesPage)
from .theme import C, LEVEL_COLOR
from .widgets import Banner, confirm, info, label

log = logging.getLogger(__name__)

NAV = [("dashboard", "Panel", "dashboard", DashboardPage),
       ("scan", "Análisis", "scan", ScanPage),
       ("threats", "Amenazas", "bug", ThreatsPage),
       ("quarantine", "Cuarentena", "box", QuarantinePage),
       ("updates", "Actualizaciones", "refresh", UpdatesPage),
       ("protection", "Protección", "eye", ProtectionPage),
       ("history", "Historial", "clock", HistoryPage),
       ("logs", "Registros", "list", LogsPage),
       ("settings", "Ajustes", "gear", SettingsPage)]


class _Relay(QObject):
    """Lleva resultados de hilos de fondo al hilo de la interfaz."""
    result = Signal(object, int)


class MainWindow(QMainWindow):
    def __init__(self, address: str | None = None, start_hidden: bool = False):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icons.app_icon())
        self.resize(1240, 800)
        self.setMinimumSize(980, 640)
        self.bridge = Bridge(address)
        self.status: dict | None = None
        self.connected = False
        self._quitting = False
        self._notifications_enabled = True
        self._relay = _Relay()
        self._relay.result.connect(lambda cb, code: cb(code))
        self._build()
        self._build_tray()
        self.poller = Poller(address)
        self.poller.status.connect(self._on_status)
        self.poller.events.connect(self._on_events)
        self.poller.connection.connect(self._on_connection)
        self.poller.start()
        self.poller.connection.connect(self._load_prefs)
        self.navigate("dashboard")
        if not start_hidden:
            self.show()

    # ---------------------------------------------------------------- UI
    def _build(self) -> None:
        root = QWidget()
        root.setObjectName("Root")
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        side = QWidget()
        side.setObjectName("Sidebar")
        side.setFixedWidth(232)
        sv = QVBoxLayout(side)
        sv.setContentsMargins(16, 22, 16, 18)
        sv.setSpacing(4)
        brand = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(icons.pixmap("shield_check", C["ok"], 34, 2.2))
        brand.addWidget(logo)
        names = QVBoxLayout()
        names.setSpacing(0)
        names.addWidget(label("Sylred", "Brand"))
        names.addWidget(label("ANTIVIRUS", "BrandSub"))
        brand.addLayout(names)
        brand.addStretch()
        sv.addLayout(brand)
        sv.addSpacing(22)
        self.stack = QStackedWidget()
        self.pages: dict[str, QWidget] = {}
        self.nav_buttons: dict[str, QPushButton] = {}
        group = QButtonGroup(self)
        group.setExclusive(True)
        for key, text, ic, cls in NAV:
            b = QPushButton(f"  {text}")
            b.setObjectName("Nav")
            b.setIcon(icons.icon(ic, C["muted"], 20))
            b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _=False, k=key: self.navigate(k))
            group.addButton(b)
            sv.addWidget(b)
            self.nav_buttons[key] = b
            page = cls(self)
            self.pages[key] = page
            self.stack.addWidget(page)
        sv.addStretch()
        self.side_status = label("", "Muted", wrap=True)
        sv.addWidget(self.side_status)
        sv.addWidget(label(f"v{__version__} · Sylred Computers", "BrandSub"))
        h.addWidget(side)
        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        self.banner = Banner()
        wrap = QWidget()
        wl = QVBoxLayout(wrap)
        wl.setContentsMargins(32, 16, 32, 0)
        wl.addWidget(self.banner)
        self.banner.action.clicked.connect(lambda: self.service_control("start"))
        right.addWidget(wrap)
        right.addWidget(self.stack, 1)
        rw = QWidget()
        rw.setLayout(right)
        h.addWidget(rw, 1)
        self.setCentralWidget(root)

    def _build_tray(self) -> None:
        self.tray = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(icons.app_icon(), self)
        self.tray.setToolTip(APP_NAME)
        m = QMenu()
        for text, fn in (("Abrir Sylred Antivirus", self.show_normal),
                         ("Análisis rápido", lambda: self.start_scan("quick")),
                         ("Actualizar firmas", self.run_update)):
            a = QAction(text, m)
            a.triggered.connect(fn)
            m.addAction(a)
        m.addSeparator()
        self.act_start_svc = QAction("Iniciar protección", m)
        self.act_start_svc.triggered.connect(lambda: self.service_control("start"))
        self.act_start_svc.setVisible(False)
        m.addAction(self.act_start_svc)
        self.act_stop_svc = QAction("Detener protección y salir", m)
        self.act_stop_svc.triggered.connect(self.stop_protection_and_quit)
        m.addAction(self.act_stop_svc)
        m.addSeparator()
        a = QAction("Cerrar interfaz (la protección sigue activa)", m)
        a.triggered.connect(self.quit_app)
        m.addAction(a)
        self.tray.setContextMenu(m)
        self.tray.activated.connect(
            lambda r: self.show_normal() if r in (QSystemTrayIcon.Trigger,
                                                  QSystemTrayIcon.DoubleClick) else None)
        self.tray.show()

    def show_normal(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, e: QCloseEvent) -> None:  # noqa: N802
        if self.tray and not self._quitting:
            # Cerrar la ventana no detiene nada: el servicio protege en segundo plano
            e.ignore()
            self.hide()
            return
        self.poller.stop()
        e.accept()

    def stop_protection_and_quit(self) -> None:
        """Detiene el servicio (y con él clamd) para liberar memoria y cierra la interfaz."""
        if not confirm(self, APP_NAME, "Se detendrá la protección residente y el motor "
                       "ClamAV para liberar memoria. Mientras esté detenido su equipo NO "
                       "estará protegido por Sylred Antivirus.\n\nSe volverá a iniciar "
                       "automáticamente al reiniciar Windows o al abrir el programa y pulsar "
                       "«Iniciar servicio».\n\n¿Continuar?", danger=True,
                       ok_text="Detener y salir"):
            return
        self.service_control("stop", on_success=self.quit_app)

    def quit_app(self) -> None:
        self._quitting = True
        self.poller.stop()
        if self.tray:
            self.tray.hide()
        QApplication.quit()

    # ---------------------------------------------------------- navegación
    def navigate(self, key: str, mode: str | None = None) -> None:
        page = self.pages[key]
        self.nav_buttons[key].setChecked(True)
        self.stack.setCurrentWidget(page)
        if self.connected:
            page.on_show()
            if self.status:
                page.on_status(self.status)
        if mode and isinstance(page, ScanPage):
            page.select(mode)

    # -------------------------------------------------------------- estado
    def _on_connection(self, ok: bool) -> None:
        self.connected = ok
        if self.tray:
            self.act_stop_svc.setVisible(ok)
            self.act_start_svc.setVisible(not ok)
        if ok:
            self.banner.hide()
            self.stack.currentWidget().on_show()
        else:
            self.status = None
            self.banner.show_message("danger", "No hay conexión con el servicio de protección. "
                                     "Su equipo no está protegido.", "Iniciar servicio")
            self.pages["dashboard"].set_disconnected()
            self.pages["settings"].set_disconnected()
            self.side_status.setText("● Servicio detenido")
            self.side_status.setStyleSheet(f"color: {C['danger']};")
            if self.tray:
                self.tray.setIcon(icons.app_icon(C["danger"]))

    def _on_status(self, st: dict) -> None:
        self.status = st
        level = st["protection"]["level"]
        scan = st.get("scan")
        self.poller.fast = bool(scan and scan["state"] == "running")
        self.pages["dashboard"].on_status(st)
        cur = self.stack.currentWidget()
        if cur is not self.pages["dashboard"]:
            cur.on_status(st)
        text = {"protected": "● Protegido", "warning": "● Atención", "danger": "● En riesgo"}[level]
        self.side_status.setText(text)
        self.side_status.setStyleSheet(f"color: {LEVEL_COLOR[level]}; font-weight: 600;")
        if self.tray:
            self.tray.setIcon(icons.app_icon(LEVEL_COLOR[level]))
            self.tray.setToolTip(f"{APP_NAME} — {text[2:]}")

    def _on_events(self, events: list) -> None:
        notify = self._notifications_enabled
        for ev in events:
            log.info("Evento: %s", ev["message"])
            if not notify or not self.tray:
                continue
            if ev["level"] in ("danger", "error", "warning") or ev["kind"] in (
                    "scan_finished", "removable_inserted"):
                icon = {"danger": QSystemTrayIcon.Critical, "error": QSystemTrayIcon.Critical,
                        "warning": QSystemTrayIcon.Warning}.get(ev["level"],
                                                                QSystemTrayIcon.Information)
                body = ev["message"]
                if ev["data"].get("path"):
                    body += f"\n{ev['data']['path']}"
                self.tray.showMessage(APP_NAME, body, icon, 8000)
        cur = self.stack.currentWidget()
        if any(e["kind"] in ("threat", "quarantined", "scan_finished", "update_finished")
               for e in events):
            cur.on_show()

    def _load_prefs(self, ok: bool) -> None:
        if ok:
            self.bridge.call("settings.get", lambda s: setattr(
                self, "_notifications_enabled", bool(s.get("notifications", True))))

    # ------------------------------------------------------------- acciones
    def show_error(self, msg: str, code: str = "error") -> None:
        if code == "unavailable":
            return  # ya lo indica el banner
        info(self, APP_NAME, msg, error=True)

    def start_scan(self, kind: str, paths: list[str] | None = None) -> None:
        if not self.connected:
            return self.show_error("El servicio de protección no está disponible.")
        args = {"kind": kind}
        if paths:
            args["paths"] = paths
        self.navigate("scan")
        self.bridge.call("scan.start", lambda _: None, self.show_error, **args)

    def run_update(self) -> None:
        self.bridge.call("update.run", lambda started: None if started else info(
            self, APP_NAME, "Ya hay una actualización en curso."), self.show_error)

    def admin(self, cmd: str, args: dict, on_done: Callable[[], None] | None) -> None:
        def finished(code: int) -> None:
            if code == ADMIN_CANCELLED:
                info(self, APP_NAME, "Operación cancelada: no se concedió la autorización.")
            elif code not in (0, 1):  # 1 = el proceso elevado ya mostró el error
                info(self, APP_NAME, "No se pudo completar la operación con privilegios "
                     "de administrador.", error=True)
            if on_done:
                QTimer.singleShot(300, on_done)
        run_admin_action(cmd, args, lambda code: self._relay.result.emit(finished, code))

    def service_control(self, action: str,
                        on_success: Callable[[], None] | None = None) -> None:
        def finished(code: int) -> None:
            if code == 0:
                if on_success:
                    on_success()
            elif code != ADMIN_CANCELLED:
                info(self, APP_NAME, "No se pudo controlar el servicio.", error=True)
        run_service_control(action, lambda code: self._relay.result.emit(finished, code))
