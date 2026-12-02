"""Páginas de la ventana principal."""
from __future__ import annotations

import os
from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QFormLayout, QGridLayout,
                               QHBoxLayout, QLineEdit, QListWidget, QPlainTextEdit,
                               QProgressBar, QScrollArea, QSpinBox, QTabWidget, QVBoxLayout,
                               QWidget)

from .theme import C, LEVEL_COLOR
from .widgets import (Card, PageHeader, ShieldHero, StatCard, Tile, button, confirm, fill_table,
                      fmt_bytes, fmt_duration, fmt_iso, fmt_time, info, label, make_table,
                      selected_keys)

if TYPE_CHECKING:
    from .main_window import MainWindow

KIND_ES = {"quick": "Rápido", "full": "Completo", "custom": "Personalizado", "drive": "Unidad"}
STATE_ES = {"completed": "Finalizado", "cancelled": "Detenido", "failed": "Fallido",
            "running": "En curso"}
THREAT_STATUS = {"detected": ("Pendiente", C["danger"]), "quarantined": ("En cuarentena", C["warn"]),
                 "deleted": ("Eliminada", C["ok"]), "ignored": ("Ignorada", C["muted"]),
                 "restored": ("Restaurada", C["info"]), "missing": ("Archivo no encontrado", C["muted"])}
ENGINE_ES = {"running": ("Activo", C["ok"]), "loading": ("Cargando firmas…", C["warn"]),
             "no_database": ("Sin firmas", C["danger"]), "error": ("Error", C["danger"]),
             "stopped": ("Detenido", C["danger"])}


def open_release_url(parent: QWidget, url: str | None) -> None:
    """Abre solo enlaces de Releases del repositorio oficial (validado también en el servicio)."""
    from PySide6.QtCore import QUrl
    from PySide6.QtGui import QDesktopServices

    from .. import UPDATE_REPO
    if url and UPDATE_REPO and url.startswith(f"https://github.com/{UPDATE_REPO}/releases/"):
        QDesktopServices.openUrl(QUrl(url))
    else:
        info(parent, "Actualización", "El enlace de descarga no es válido.", error=True)


class Page(QWidget):
    def __init__(self, ctx: "MainWindow", title: str, subtitle: str = "", scroll: bool = False):
        super().__init__()
        self.ctx = ctx
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        body = QWidget()
        body.setObjectName("PageBody")
        self.lay = QVBoxLayout(body)
        self.lay.setContentsMargins(32, 26, 32, 26)
        self.lay.setSpacing(16)
        self.lay.addWidget(PageHeader(title, subtitle))
        if scroll:
            sa = QScrollArea()
            sa.setWidgetResizable(True)
            sa.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            sa.setWidget(body)
            outer.addWidget(sa)
        else:
            outer.addWidget(body)

    def on_show(self) -> None:
        pass

    def on_status(self, st: dict) -> None:
        pass


# --------------------------------------------------------------------- Panel
class DashboardPage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Panel de protección", "Estado general de su equipo", scroll=True)
        hero = Card(padding=24)
        row = QHBoxLayout()
        self.shield = ShieldHero()
        row.addWidget(self.shield)
        col = QVBoxLayout()
        self.hero_title = label("Conectando con el servicio…", "HeroTitle", wrap=True)
        self.hero_sub = label("", "Muted", wrap=True)
        col.addStretch()
        col.addWidget(self.hero_title)
        col.addWidget(self.hero_sub)
        btns = QHBoxLayout()
        self.b_quick = button("Análisis rápido", "bolt", "Primary")
        self.b_update = button("Actualizar firmas", "refresh")
        self.b_threats = button("Revisar amenazas", "bug", "Danger", C["danger"])
        self.b_quick.clicked.connect(lambda: ctx.start_scan("quick"))
        self.b_update.clicked.connect(ctx.run_update)
        self.b_threats.clicked.connect(lambda: ctx.navigate("threats"))
        for b in (self.b_quick, self.b_update, self.b_threats):
            btns.addWidget(b)
        btns.addStretch()
        col.addLayout(btns)
        col.addStretch()
        row.addLayout(col, 1)
        row.setSpacing(24)
        hero.lay.addLayout(row)
        self.lay.addWidget(hero)

        self.upd = Card()
        self.upd.setStyleSheet(f"QFrame#Card {{ border: 1px solid {C['warn']}; }}")
        ur = QHBoxLayout()
        self.upd_text = label("", wrap=True)
        self.upd_btn = button("Descargar", "refresh", "Primary")
        self.upd_btn.clicked.connect(self._open_update)
        ur.addWidget(self.upd_text, 1)
        ur.addWidget(self.upd_btn)
        self.upd.lay.addLayout(ur)
        self.upd.hide()
        self._upd_url = None
        self.lay.addWidget(self.upd)

        grid = QGridLayout()
        grid.setSpacing(14)
        self.c_engine = StatCard("Motor ClamAV", "server")
        self.c_sigs = StatCard("Firmas de virus", "shield")
        self.c_update = StatCard("Última actualización", "refresh")
        self.c_threats = StatCard("Amenazas detectadas", "bug")
        self.c_scan = StatCard("Último análisis", "scan")
        self.c_res = StatCard("Protección residente", "eye")
        for i, c in enumerate((self.c_engine, self.c_sigs, self.c_update,
                               self.c_threats, self.c_scan, self.c_res)):
            grid.addWidget(c, i // 3, i % 3)
        self.lay.addLayout(grid)

        self.lay.addWidget(label("Accesos rápidos", "CardTitle"))
        tiles = QHBoxLayout()
        tiles.setSpacing(14)
        for text, desc, ic, kind in (
                ("Análisis completo", "Todas las unidades", "disk", "full"),
                ("Personalizado", "Carpetas o archivos", "folder", "custom"),
                ("Unidad USB", "Memorias y discos externos", "usb", "drive"),
                ("Cuarentena", "Archivos aislados", "box", None)):
            b = Tile(text, desc, ic)
            if kind == "full":
                b.clicked.connect(lambda: ctx.start_scan("full"))
            elif kind:
                b.clicked.connect(lambda _=False, k=kind: ctx.navigate("scan", mode=k))
            else:
                b.clicked.connect(lambda: ctx.navigate("quarantine"))
            tiles.addWidget(b)
        self.lay.addLayout(tiles)
        self.lay.addStretch()

    def _open_update(self) -> None:
        open_release_url(self, self._upd_url)

    def set_disconnected(self) -> None:
        self.shield.set_state("danger", False)
        self.hero_title.setText("Servicio de protección no disponible")
        self.hero_sub.setText("El servicio de Sylred Antivirus no responde. Inícielo desde "
                              "Ajustes o reinicie el equipo.")
        self.b_threats.hide()

    def on_status(self, st: dict) -> None:
        prot = st["protection"]
        level = prot["level"]
        scanning = bool(st.get("scan") and st["scan"]["state"] == "running")
        self.shield.set_state(level, scanning or st["update_running"])
        self.hero_title.setText({"protected": "Su equipo está protegido",
                                 "warning": "Su equipo necesita atención",
                                 "danger": "Su equipo está en riesgo"}[level])
        self.hero_title.setStyleSheet(f"color: {LEVEL_COLOR[level]};")
        sub = " · ".join(prot["issues"]) or "Motor activo, firmas al día y vigilancia en tiempo real."
        if scanning:
            sub = f"Análisis en curso: {st['scan']['files']} archivos analizados. " + sub
        self.hero_sub.setText(sub)
        self.b_threats.setVisible(st["threats"]["active"] > 0)
        self.b_update.setEnabled(not st["update_running"])
        self.b_update.setText("Actualizando…" if st["update_running"] else "Actualizar firmas")

        vi = st.get("versions") or {}
        if vi.get("app_outdated"):
            self._upd_url = vi.get("app_url")
            self.upd_text.setText(f"Hay una versión nueva de Sylred Antivirus: {vi['app_latest']} "
                                  f"(tiene la {vi['app_current']}). Incluye las últimas "
                                  "correcciones del motor y del programa.")
            self.upd_btn.show()
            self.upd.show()
        elif vi.get("engine_outdated"):
            self.upd_text.setText(f"El motor ClamAV instalado ({vi['engine_installed']}) tiene una "
                                  f"versión más reciente ({vi['engine_latest']}) con correcciones de "
                                  "seguridad. Instale la próxima versión de Sylred Antivirus en "
                                  "cuanto esté disponible.")
            self.upd_btn.hide()
            self.upd.show()
        else:
            self.upd.hide()

        e = st["engine"]
        name, color = ENGINE_ES.get(e["state"], (e["state"], C["muted"]))
        ver = (e.get("version") or "").split("/")[0]
        self.c_engine.set(name, ver or "ClamAV", color)
        daily = st["databases"].get("daily")
        age = st.get("signatures_age_hours")
        outdated = age is not None and age > st["outdated_after_hours"]
        if daily:
            total = sum(d["signatures"] for d in st["databases"].values())
            self.c_sigs.set(f"v{daily['version']}", f"{total:,} firmas · {fmt_iso(daily['built'])}"
                            .replace(",", "."), C["warn"] if outdated else C["ok"])
        else:
            n = len(st["databases"])
            self.c_sigs.set("Sin firmas oficiales" if not n else f"{n} bases",
                            "Se descargarán automáticamente", C["danger"])
        lu, la = st.get("last_update"), st.get("last_update_attempt")
        if la and not la["success"]:
            self.c_update.set(fmt_time(la["finished"]), la["message"], C["warn"])
        else:
            self.c_update.set(fmt_time(lu["finished"]) if lu else "Nunca",
                              lu["message"] if lu else "Pendiente", None)
        t = st["threats"]
        self.c_threats.set(str(t["active"]), f"{t['total']} en total · {st['quarantine_count']} "
                           "en cuarentena", C["danger"] if t["active"] else C["ok"])
        ls = st.get("last_scan")
        if ls:
            self.c_scan.set(fmt_time(ls["finished"] or ls["started"]),
                            f"{KIND_ES.get(ls['kind'], ls['kind'])} · {STATE_ES.get(ls['status'], '')}"
                            f" · {ls['files']} archivos · {ls['threats']} amenazas")
        else:
            self.c_scan.set("Nunca", "Se recomienda un análisis completo")
        r = st["resident"]
        self.c_res.set("Activa" if r.get("running") else "Desactivada",
                       f"{r.get('files_scanned', 0)} archivos analizados · "
                       f"{len(r.get('watched', []))} ubicaciones" if r.get("running") else
                       "Actívela en Protección", C["ok"] if r.get("running") else C["warn"])


# ------------------------------------------------------------------ Análisis
class ScanPage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Análisis", "Busque malware en su equipo con el motor ClamAV",
                         scroll=True)
        tiles = QHBoxLayout()
        tiles.setSpacing(14)
        specs = (("quick", "bolt", "Rápido", "Procesos, inicio automático, descargas y temporales"),
                 ("full", "disk", "Completo", "Todas las unidades fijas del equipo"),
                 ("custom", "folder", "Personalizado", "Carpetas y archivos que usted elija"),
                 ("drive", "usb", "Unidad externa", "Memorias USB y discos externos"))
        self.tiles = {}
        for kind, ic, title, desc in specs:
            b = Tile(title, desc, ic)
            b.clicked.connect(lambda _=False, k=kind: self.select(k))
            tiles.addWidget(b)
            self.tiles[kind] = b
        self.lay.addLayout(tiles)

        # Panel personalizado
        self.custom = Card()
        self.custom.lay.addWidget(label("Elementos a analizar", "CardTitle"))
        self.paths = QListWidget()
        self.paths.setMinimumHeight(120)
        self.custom.lay.addWidget(self.paths)
        r = QHBoxLayout()
        b1, b2, b3 = button("Añadir carpeta", "folder"), button("Añadir archivos", "plus"), \
            button("Quitar", "x")
        self.b_custom = button("Analizar", "scan", "Primary")
        b1.clicked.connect(self._add_folder)
        b2.clicked.connect(self._add_files)
        b3.clicked.connect(lambda: [self.paths.takeItem(self.paths.row(i))
                                    for i in self.paths.selectedItems()])
        self.b_custom.clicked.connect(self._start_custom)
        for b in (b1, b2, b3):
            r.addWidget(b)
        r.addStretch()
        r.addWidget(self.b_custom)
        self.custom.lay.addLayout(r)
        self.lay.addWidget(self.custom)

        # Panel unidad
        self.drive = Card()
        self.drive.lay.addWidget(label("Unidad a analizar", "CardTitle"))
        r = QHBoxLayout()
        self.drives = QComboBox()
        self.drives.setMinimumWidth(320)
        b_ref = button("Actualizar lista", "refresh")
        self.b_drive = button("Analizar unidad", "scan", "Primary")
        b_ref.clicked.connect(self.load_drives)
        self.b_drive.clicked.connect(self._start_drive)
        r.addWidget(self.drives, 1)
        r.addWidget(b_ref)
        r.addWidget(self.b_drive)
        self.drive.lay.addLayout(r)
        self.lay.addWidget(self.drive)

        # Progreso
        self.prog = Card(padding=22)
        top = QHBoxLayout()
        self.p_title = label("Ningún análisis en curso", "CardValue")
        self.b_stop = button("Detener", "stop", "Danger", C["danger"])
        self.b_stop.clicked.connect(self._stop)
        top.addWidget(self.p_title, 1)
        top.addWidget(self.b_stop)
        self.prog.lay.addLayout(top)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.prog.lay.addWidget(self.bar)
        stats = QGridLayout()
        self.s_files, self.s_threats = StatCard("Analizados", "list"), StatCard("Amenazas", "bug")
        self.s_time, self.s_err = StatCard("Tiempo", "clock"), StatCard("Omitidos / errores", "x")
        for i, w in enumerate((self.s_files, self.s_threats, self.s_time, self.s_err)):
            w.setMinimumHeight(96)
            stats.addWidget(w, 0, i)
        self.prog.lay.addLayout(stats)
        self.current = label("", "Muted")
        self.current.setTextInteractionFlags(Qt.NoTextInteraction)
        self.prog.lay.addWidget(self.current)
        self.hits = make_table(["Amenaza", "Archivo"], 1)
        self.hits.setMinimumHeight(140)
        self.prog.lay.addWidget(self.hits)
        rr = QHBoxLayout()
        rr.addStretch()
        b_go = button("Gestionar amenazas", "bug")
        b_go.clicked.connect(lambda: ctx.navigate("threats"))
        rr.addWidget(b_go)
        self.prog.lay.addLayout(rr)
        self.lay.addWidget(self.prog)
        self.lay.addStretch()
        self.select(None)

    def select(self, kind: str | None) -> None:
        self.custom.setVisible(kind == "custom")
        self.drive.setVisible(kind == "drive")
        if kind == "drive":
            self.load_drives()
        if kind in ("quick", "full"):
            self.ctx.start_scan(kind)

    def load_drives(self) -> None:
        def ok(drives):
            self.drives.clear()
            for d in drives:
                if not d["ready"] or d["type"] not in ("removable", "fixed") or d["system"]:
                    continue
                kind = "Extraíble" if d["type"] == "removable" else "Disco"
                self.drives.addItem(f"{d['root']}  {d['label'] or ''}  ({kind}, "
                                    f"{fmt_bytes(d['total'])})", d["root"])
            if not self.drives.count():
                self.drives.addItem("No hay unidades externas conectadas", None)
        self.ctx.bridge.call("drives.list", ok, self.ctx.show_error)

    def _add_folder(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Seleccione una carpeta")
        if d:
            self.paths.addItem(os.path.normpath(d))

    def _add_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, "Seleccione archivos")
        for f in files:
            self.paths.addItem(os.path.normpath(f))

    def _start_custom(self) -> None:
        items = [self.paths.item(i).text() for i in range(self.paths.count())]
        if not items:
            info(self, "Análisis personalizado", "Añada al menos una carpeta o archivo.")
            return
        self.ctx.start_scan("custom", items)

    def _start_drive(self) -> None:
        root = self.drives.currentData()
        if root:
            self.ctx.start_scan("drive", [root])

    def _stop(self) -> None:
        if confirm(self, "Detener análisis", "¿Desea detener el análisis en curso?"):
            self.ctx.bridge.call("scan.cancel", None, self.ctx.show_error)

    def on_status(self, st: dict) -> None:
        s = st.get("scan")
        running = bool(s and s["state"] == "running")
        for b in (self.b_custom, self.b_drive, *self.tiles.values()):
            b.setEnabled(not running and st["engine"]["state"] == "running")
        self.b_stop.setVisible(running)
        if not s:
            return
        kind = KIND_ES.get(s["kind"], s["kind"])
        if running:
            self.p_title.setText(f"Análisis {kind.lower()} en curso…")
            if s["progress"] is None:
                self.bar.setRange(0, 0)     # animación indeterminada
            else:
                self.bar.setRange(0, 1000)
                self.bar.setValue(int(s["progress"] * 1000))
            cur = s.get("current") or ""
            self.current.setText(self.current.fontMetrics().elidedText(
                f"Analizando: {cur}", Qt.ElideMiddle, max(200, self.current.width())))
        else:
            self.bar.setRange(0, 1000)
            self.bar.setValue(1000 if s["state"] == "completed" else self.bar.value())
            self.p_title.setText(f"Análisis {kind.lower()}: {STATE_ES.get(s['state'], s['state'])}")
            self.current.setText(s.get("message") or "")
        self.s_files.set(f"{s['files']:,}".replace(",", "."), fmt_bytes(s["bytes"]))
        self.s_threats.set(str(s["threats"]), "", C["danger"] if s["threats"] else C["ok"])
        self.s_time.set(fmt_duration(s["elapsed"]))
        self.s_err.set(f"{s['skipped']} / {s['errors']}")
        if self.hits.rowCount() != len(s["hits"]):
            fill_table(self.hits, [[h["signature"], h["path"]] for h in s["hits"]],
                       colors={0: [C["danger"]] * len(s["hits"])})


# ------------------------------------------------------------------ Amenazas
class ThreatsPage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Amenazas", "Ningún archivo se elimina sin su autorización")
        r = QHBoxLayout()
        self.only_active = QCheckBox("Mostrar solo pendientes")
        self.only_active.setChecked(True)
        self.only_active.toggled.connect(self.on_show)
        r.addWidget(self.only_active)
        r.addStretch()
        self.b_q = button("Poner en cuarentena", "box", "Primary")
        self.b_del = button("Eliminar", "trash", "Danger", C["danger"])
        self.b_ign = button("Ignorar", "x")
        self.b_q.clicked.connect(self._quarantine)
        self.b_del.clicked.connect(self._delete)
        self.b_ign.clicked.connect(self._ignore)
        for b in (self.b_ign, self.b_del, self.b_q):
            r.addWidget(b)
        self.lay.addLayout(r)
        self.table = make_table(["Amenaza", "Ubicación", "Detectada", "Origen", "Estado"], 1)
        self.lay.addWidget(self.table, 1)
        self.lay.addWidget(label("«Eliminar» e «Ignorar» piden confirmación de administrador. "
                                 "La cuarentena es reversible.", "Muted"))
        self._last_counts = None

    def on_show(self) -> None:
        def ok(rows):
            fill_table(self.table, [[t["signature"], t["path"], fmt_time(t["detected"]),
                                     "Tiempo real" if t["source"] == "resident" else "Análisis",
                                     THREAT_STATUS.get(t["status"], (t["status"],))[0]]
                                    for t in rows],
                       keys=[t["id"] for t in rows],
                       colors={0: [C["danger"]] * len(rows),
                               4: [THREAT_STATUS.get(t["status"], ("", None))[1] for t in rows]})
        self.ctx.bridge.call("threats.list", ok, self.ctx.show_error,
                             active_only=self.only_active.isChecked())

    def on_status(self, st: dict) -> None:
        counts = (st["threats"]["total"], st["threats"]["active"], st["quarantine_count"])
        if counts != self._last_counts:
            self._last_counts = counts
            self.on_show()

    def _ids(self) -> list[int]:
        ids = selected_keys(self.table)
        if not ids:
            info(self, "Amenazas", "Seleccione una o varias amenazas de la lista.")
        return ids

    def _quarantine(self) -> None:
        ids = self._ids()
        if ids and confirm(self, "Cuarentena", f"Se aislarán {len(ids)} archivo(s) en la cuarentena "
                           "cifrada. Podrá restaurarlos más adelante.", ok_text="Aislar"):
            for i in ids:
                self.ctx.bridge.call("threats.quarantine", lambda _: self.on_show(),
                                     self.ctx.show_error, id=i)

    def _delete(self) -> None:
        ids = self._ids()
        if ids and confirm(self, "Eliminar amenazas", f"Se eliminarán DEFINITIVAMENTE {len(ids)} "
                           "archivo(s). Esta acción no se puede deshacer.", danger=True,
                           ok_text="Eliminar"):
            for i in ids:
                self.ctx.admin("threats.delete", {"id": i}, self.on_show)

    def _ignore(self) -> None:
        ids = self._ids()
        if ids and confirm(self, "Ignorar amenazas", "Los archivos permanecerán en su ubicación y "
                           "podrían dañar el equipo. ¿Continuar?", danger=True, ok_text="Ignorar"):
            for i in ids:
                self.ctx.admin("threats.ignore", {"id": i}, self.on_show)


# ---------------------------------------------------------------- Cuarentena
class QuarantinePage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Cuarentena", "Archivos aislados y cifrados (AES-256-GCM). "
                         "No pueden ejecutarse ni dañar el equipo.")
        r = QHBoxLayout()
        r.addStretch()
        self.b_res = button("Restaurar", "restore")
        self.b_del = button("Eliminar definitivamente", "trash", "Danger", C["danger"])
        self.b_res.clicked.connect(self._restore)
        self.b_del.clicked.connect(self._delete)
        r.addWidget(self.b_res)
        r.addWidget(self.b_del)
        self.lay.addLayout(r)
        self.table = make_table(["Amenaza", "Ubicación original", "Fecha", "Tamaño", "SHA-256"], 1)
        self.lay.addWidget(self.table, 1)
        self._count = None

    def on_show(self) -> None:
        def ok(rows):
            fill_table(self.table, [[q["signature"], q["original_path"], fmt_time(q["quarantined"]),
                                     fmt_bytes(q["size"]), q["sha256"][:16] + "…"] for q in rows],
                       keys=[q["id"] for q in rows], colors={0: [C["warn"]] * len(rows)})
        self.ctx.bridge.call("quarantine.list", ok, self.ctx.show_error)

    def on_status(self, st: dict) -> None:
        if st["quarantine_count"] != self._count:
            self._count = st["quarantine_count"]
            self.on_show()

    def _restore(self) -> None:
        ids = selected_keys(self.table)
        if not ids:
            return info(self, "Cuarentena", "Seleccione los elementos a restaurar.")
        if confirm(self, "Restaurar archivos", "Va a devolver archivos detectados como MALICIOSOS "
                   "a su ubicación original. Hágalo solo si está seguro de que es un falso "
                   "positivo.\n\nSe solicitará autorización de administrador.", danger=True,
                   ok_text="Restaurar"):
            for i in ids:
                self.ctx.admin("quarantine.restore", {"id": i}, self.on_show)

    def _delete(self) -> None:
        ids = selected_keys(self.table)
        if ids and confirm(self, "Eliminar definitivamente", f"Se destruirán {len(ids)} archivo(s) "
                           "de la cuarentena. No podrán recuperarse.", danger=True,
                           ok_text="Eliminar"):
            for i in ids:
                self.ctx.admin("quarantine.delete", {"id": i}, self.on_show)


# ----------------------------------------------------------- Actualizaciones
class UpdatesPage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Actualizaciones", "Firmas de virus oficiales de ClamAV (FreshClam)",
                         scroll=True)
        r = QHBoxLayout()
        self.b_upd = button("Actualizar ahora", "refresh", "Primary")
        self.b_chk = button("Comprobar servidores", "server")
        self.b_upd.clicked.connect(ctx.run_update)
        self.b_chk.clicked.connect(self._check)
        self.b_ver = button("Buscar versión nueva del programa", "shield")
        self.b_ver.clicked.connect(self._check_versions)
        r.addWidget(self.b_upd)
        r.addWidget(self.b_chk)
        r.addWidget(self.b_ver)
        r.addStretch()
        self.lay.addLayout(r)
        self.servers = label("", "Muted", wrap=True)
        self.lay.addWidget(self.servers)
        grid = QHBoxLayout()
        self.db_cards = {n: StatCard(t, "shield") for n, t in
                         (("main", "Base principal (main)"), ("daily", "Base diaria (daily)"),
                          ("bytecode", "Bytecode"))}
        for c in self.db_cards.values():
            c.setMaximumHeight(130)
            grid.addWidget(c)
        self.lay.addLayout(grid)
        self.sched = label("", "Muted", wrap=True)
        self.lay.addWidget(self.sched)
        self.versions = label("", "Muted", wrap=True)
        self.lay.addWidget(self.versions)
        self.lay.addWidget(label("Historial de actualizaciones", "CardTitle"))
        self.table = make_table(["Fecha", "Resultado", "Origen", "Daily", "Duración"], 1)
        self.table.setMinimumHeight(260)
        self.lay.addWidget(self.table)
        self._last = None

    def on_show(self) -> None:
        def ok(rows):
            fill_table(self.table, [[fmt_time(u["started"]), u["message"], u["trigger"],
                                     u["versions"].get("daily", {}).get("version", "—"),
                                     fmt_duration(u["finished"] - u["started"])] for u in rows],
                       colors={1: [C["ok"] if u["success"] else C["danger"] for u in rows]})
        self.ctx.bridge.call("history.updates", ok, self.ctx.show_error)

    def on_status(self, st: dict) -> None:
        self.b_upd.setEnabled(not st["update_running"])
        self.b_upd.setText("Actualizando…" if st["update_running"] else "Actualizar ahora")
        for name, card in self.db_cards.items():
            d = st["databases"].get(name)
            if d:
                card.set(f"v{d['version']}", f"{d['signatures']:,} firmas · {fmt_iso(d['built'])}"
                         .replace(",", "."))
            else:
                card.set("No instalada", "", C["danger"] if name != "bytecode" else C["muted"])
        lu = st.get("last_update")
        self.sched.setText(f"Actualización automática cada {st['update_interval_hours']} h. "
                           f"Última correcta: {fmt_time(lu['finished']) if lu else 'nunca'}.")
        self._show_versions(st.get("versions"), st["engine"].get("version"))
        key = st.get("last_update_attempt") and st["last_update_attempt"]["id"]
        if key != self._last:
            self._last = key
            self.on_show()

    def _show_versions(self, vi: dict | None, engine: str | None) -> None:
        from .. import __version__
        eng = (engine or "").split("/")[0].replace("ClamAV ", "") or "—"
        text = f"Programa: Sylred Antivirus {__version__} · Motor: ClamAV {eng}"
        if vi:
            if vi.get("engine_latest"):
                text += f" (última publicada: {vi['engine_latest']})"
            if vi.get("app_latest"):
                text += f" · Última versión del programa: {vi['app_latest']}"
            text += f" · Comprobado: {fmt_time(vi['checked'])}"
        self.versions.setText(text)

    def _check_versions(self) -> None:
        self.b_ver.setEnabled(False)

        def ok(vi):
            self.b_ver.setEnabled(True)
            if not vi:
                return
            if vi.get("app_outdated"):
                if confirm(self, "Versión nueva", f"Hay disponible Sylred Antivirus "
                           f"{vi['app_latest']}. ¿Abrir la página de descarga?", ok_text="Abrir"):
                    open_release_url(self, vi.get("app_url"))
            else:
                info(self, "Versiones", "Tiene la última versión publicada del programa."
                     if vi.get("app_latest") else "No se pudo consultar la última versión "
                     "publicada (sin conexión o repositorio no configurado).")

        def err(msg, code):
            self.b_ver.setEnabled(True)
            self.ctx.show_error(msg, code)
        self.ctx.bridge.call("update.check_versions", ok, err)

    def _check(self) -> None:
        self.b_chk.setEnabled(False)
        self.servers.setText("Comprobando conexión con database.clamav.net…")

        def ok(r):
            self.b_chk.setEnabled(True)
            parts = []
            if r["cdn_reachable"]:
                parts.append(f"✔ Servidor de firmas accesible (HTTP {r['cdn_status']}).")
            else:
                parts.append(f"✖ {r['error'] or 'Servidor no accesible'}.")
            dns = r.get("dns")
            if dns:
                parts.append(f"Versión publicada: daily {dns['daily']}, main {dns['main']}, "
                             f"motor recomendado ClamAV {dns['engine']}.")
            self.servers.setText(" ".join(parts))

        def err(msg, code):
            self.b_chk.setEnabled(True)
            self.servers.setText(msg)
        self.ctx.bridge.call("update.check_servers", ok, err)


# ---------------------------------------------------------------- Protección
class ProtectionPage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Protección residente",
                         "Vigilancia continua de archivos nuevos y modificados", scroll=True)
        self.state_card = StatCard("Estado", "eye")
        self.lay.addWidget(self.state_card)
        cfg = Card()
        self.enabled = QCheckBox("Activar protección residente")
        self.action = QComboBox()
        self.action.addItem("Enviar a cuarentena automáticamente (recomendado)", "quarantine")
        self.action.addItem("Solo avisar", "alert")
        self.usb = QCheckBox("Analizar automáticamente las unidades USB al conectarlas")
        cfg.lay.addWidget(self.enabled)
        f = QFormLayout()
        f.addRow("Al detectar una amenaza:", self.action)
        cfg.lay.addLayout(f)
        cfg.lay.addWidget(self.usb)
        cfg.lay.addWidget(label("Carpetas adicionales vigiladas", "CardTitle"))
        self.extra = QListWidget()
        self.extra.setMaximumHeight(110)
        cfg.lay.addWidget(self.extra)
        r = QHBoxLayout()
        b_add, b_rm = button("Añadir carpeta", "plus"), button("Quitar", "x")
        b_add.clicked.connect(self._add)
        b_rm.clicked.connect(lambda: [self.extra.takeItem(self.extra.row(i))
                                      for i in self.extra.selectedItems()])
        self.b_save = button("Guardar cambios", "check", "Primary")
        self.b_save.clicked.connect(self._save)
        r.addWidget(b_add)
        r.addWidget(b_rm)
        r.addStretch()
        r.addWidget(self.b_save)
        cfg.lay.addLayout(r)
        self.lay.addWidget(cfg)
        self.lay.addWidget(label("Ubicaciones vigiladas actualmente", "CardTitle"))
        self.watched = QListWidget()
        self.watched.setMinimumHeight(150)
        self.lay.addWidget(self.watched)
        note = Card()
        note.lay.addWidget(label("Alcance de esta protección", "CardTitle"))
        note.lay.addWidget(label(
            "Sylred Antivirus analiza con ClamAV cada archivo que se crea o modifica en las "
            "carpetas de mayor riesgo (Descargas, Escritorio, Documentos, temporales, inicio "
            "automático y unidades USB) segundos después de escribirse, y lo aísla si es "
            "malicioso. No intercepta la apertura o ejecución de archivos a nivel de sistema: "
            "para ello se necesita un controlador minifiltro de kernel firmado por Microsoft. "
            "Windows Defender sigue activo y complementa esta protección.", wrap=True))
        self.lay.addWidget(note)
        self.lay.addStretch()

    def on_show(self) -> None:
        def ok(s):
            self.enabled.setChecked(s["resident_enabled"])
            self.action.setCurrentIndex(max(0, self.action.findData(s["resident_action"])))
            self.usb.setChecked(s["scan_removable_on_insert"])
            self.extra.clear()
            self.extra.addItems(s["resident_extra_paths"])
        self.ctx.bridge.call("settings.get", ok, self.ctx.show_error)

    def on_status(self, st: dict) -> None:
        r = st["resident"]
        if r.get("running"):
            last = r.get("last_detection")
            self.state_card.set("Activa", f"{r['files_scanned']} archivos analizados · "
                                f"{r['threats']} amenazas" + (f" · última: {last['signature']}"
                                                              if last else ""), C["ok"])
        else:
            self.state_card.set("Desactivada", "Su equipo no se vigila en tiempo real", C["warn"])
        watched = r.get("watched", [])
        if self.watched.count() != len(watched):
            self.watched.clear()
            self.watched.addItems(watched)

    def _add(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Carpeta a vigilar")
        if d:
            self.extra.addItem(os.path.normpath(d))

    def _save(self) -> None:
        changes = {"resident_enabled": self.enabled.isChecked(),
                   "resident_action": self.action.currentData(),
                   "scan_removable_on_insert": self.usb.isChecked(),
                   "resident_extra_paths": [self.extra.item(i).text()
                                            for i in range(self.extra.count())]}
        if not changes["resident_enabled"] and not confirm(
                self, "Desactivar protección", "Su equipo dejará de vigilarse en tiempo real. "
                "¿Desea continuar?", danger=True, ok_text="Desactivar"):
            return
        self.ctx.admin("settings.set", {"changes": changes}, self.on_show)


# ----------------------------------------------------------------- Historial
class HistoryPage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Historial", "Análisis realizados y registro de amenazas")
        tabs = QTabWidget()
        self.scans = make_table(["Fecha", "Tipo", "Estado", "Archivos", "Amenazas", "Duración",
                                 "Detalle"], 6)
        self.threats = make_table(["Fecha", "Amenaza", "Ubicación", "Origen", "Estado"], 2)
        tabs.addTab(self.scans, "Análisis")
        tabs.addTab(self.threats, "Amenazas detectadas")
        self.lay.addWidget(tabs, 1)

    def on_show(self) -> None:
        def ok(rows):
            fill_table(self.scans, [[fmt_time(s["started"]), KIND_ES.get(s["kind"], s["kind"]),
                                     STATE_ES.get(s["status"], s["status"]), s["files"],
                                     s["threats"],
                                     fmt_duration((s["finished"] or s["started"]) - s["started"]),
                                     s["message"] or ""] for s in rows],
                       colors={4: [C["danger"] if s["threats"] else None for s in rows]})

        def ok2(rows):
            fill_table(self.threats, [[fmt_time(t["detected"]), t["signature"], t["path"],
                                       "Tiempo real" if t["source"] == "resident" else "Análisis",
                                       THREAT_STATUS.get(t["status"], (t["status"],))[0]]
                                      for t in rows], colors={1: [C["danger"]] * len(rows)})
        self.ctx.bridge.call("history.scans", ok, self.ctx.show_error)
        self.ctx.bridge.call("threats.list", ok2, self.ctx.show_error, active_only=False)


# ----------------------------------------------------------------- Registros
class LogsPage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Registros", "Información de diagnóstico del servicio y del motor")
        r = QHBoxLayout()
        self.which = QComboBox()
        self.which.addItem("Servicio Sylred Antivirus", "service")
        self.which.addItem("Motor ClamAV (clamd)", "clamd")
        self.which.addItem("Actualizaciones (freshclam)", "freshclam")
        self.which.currentIndexChanged.connect(self.on_show)
        b = button("Actualizar", "refresh")
        b.clicked.connect(self.on_show)
        r.addWidget(self.which)
        r.addWidget(b)
        r.addStretch()
        self.lay.addLayout(r)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setStyleSheet("font-family: Consolas, 'DejaVu Sans Mono', monospace; font-size: 9pt;")
        self.lay.addWidget(self.text, 1)

    def on_show(self) -> None:
        def ok(lines):
            self.text.setPlainText("\n".join(lines) or "(sin registros)")
            self.text.verticalScrollBar().setValue(self.text.verticalScrollBar().maximum())
        self.ctx.bridge.call("logs.tail", ok, self.ctx.show_error,
                             name=self.which.currentData(), lines=800)


# ------------------------------------------------------------------- Ajustes
class SettingsPage(Page):
    def __init__(self, ctx):
        super().__init__(ctx, "Ajustes", "Los cambios requieren autorización de administrador",
                         scroll=True)
        c = Card()
        f = QFormLayout()
        f.setHorizontalSpacing(24)
        f.setVerticalSpacing(12)
        self.interval = QSpinBox(); self.interval.setRange(1, 24); self.interval.setSuffix(" h")
        self.outdated = QSpinBox(); self.outdated.setRange(12, 336); self.outdated.setSuffix(" h")
        self.maxsize = QSpinBox(); self.maxsize.setRange(1, 4000); self.maxsize.setSuffix(" MB")
        self.workers = QSpinBox(); self.workers.setRange(0, 32)
        self.workers.setSpecialValueText("Automático")
        self.archives = QCheckBox("Analizar dentro de archivos comprimidos (ZIP, RAR, 7z…)")
        self.notify = QCheckBox("Mostrar notificaciones de escritorio")
        self.proxy_host = QLineEdit(); self.proxy_host.setPlaceholderText("Sin proxy")
        self.proxy_port = QSpinBox(); self.proxy_port.setRange(0, 65535)
        self.proxy_port.setSpecialValueText("—")
        for w in (self.interval, self.outdated, self.maxsize, self.workers, self.proxy_port):
            w.setMaximumWidth(170)
        f.addRow("Buscar actualizaciones cada:", self.interval)
        f.addRow("Avisar si las firmas superan:", self.outdated)
        f.addRow("Tamaño máximo por archivo:", self.maxsize)
        f.addRow("Hilos de análisis:", self.workers)
        f.addRow("", self.archives)
        f.addRow("", self.notify)
        self.proxy_host.setMaximumWidth(320)
        pr = QHBoxLayout(); pr.addWidget(self.proxy_host); pr.addWidget(self.proxy_port)
        pr.addStretch()
        f.addRow("Proxy HTTP para actualizaciones:", pr)
        c.lay.addLayout(f)
        c.lay.addWidget(label("Exclusiones (no se analizan)", "CardTitle"))
        self.excl = QListWidget(); self.excl.setMaximumHeight(120)
        c.lay.addWidget(self.excl)
        r = QHBoxLayout()
        b_add, b_rm = button("Añadir carpeta", "plus"), button("Quitar", "x")
        b_add.clicked.connect(self._add_excl)
        b_rm.clicked.connect(lambda: [self.excl.takeItem(self.excl.row(i))
                                      for i in self.excl.selectedItems()])
        b_save = button("Guardar ajustes", "check", "Primary")
        b_save.clicked.connect(self._save)
        r.addWidget(b_add); r.addWidget(b_rm); r.addStretch(); r.addWidget(b_save)
        c.lay.addLayout(r)
        self.lay.addWidget(c)

        svc = Card()
        svc.lay.addWidget(label("Servicio de protección", "CardTitle"))
        self.svc_state = label("", wrap=True)
        svc.lay.addWidget(self.svc_state)
        r = QHBoxLayout()
        for text, act in (("Iniciar", "start"), ("Detener", "stop"), ("Reiniciar", "restart")):
            b = button(text)
            b.clicked.connect(lambda _=False, a=act: self._service(a))
            r.addWidget(b)
        b_eng = button("Reiniciar motor ClamAV", "refresh")
        b_eng.clicked.connect(lambda: ctx.admin("engine.restart", {}, None))
        r.addWidget(b_eng)
        r.addStretch()
        svc.lay.addLayout(r)
        self.lay.addWidget(svc)
        about = Card()
        from .. import VENDOR, __version__
        about.lay.addWidget(label("Acerca de", "CardTitle"))
        self.about = label(f"Sylred Antivirus {__version__} · {VENDOR}\nMotor de detección: "
                           "ClamAV® (Cisco Talos, licencia GPLv2). Firmas: FreshClam.", wrap=True)
        about.lay.addWidget(self.about)
        self.lay.addWidget(about)
        self.lay.addStretch()

    def on_show(self) -> None:
        def ok(s):
            self.interval.setValue(s["update_interval_hours"])
            self.outdated.setValue(s["outdated_after_hours"])
            self.maxsize.setValue(s["max_file_size_mb"])
            self.workers.setValue(s["scan_workers"])
            self.archives.setChecked(s["scan_archives"])
            self.notify.setChecked(s["notifications"])
            self.proxy_host.setText(s["proxy_host"])
            self.proxy_port.setValue(s["proxy_port"])
            self.excl.clear()
            self.excl.addItems(s["exclusions"])
        self.ctx.bridge.call("settings.get", ok, self.ctx.show_error)

    def on_status(self, st: dict) -> None:
        e = st["engine"]
        self.svc_state.setText(f"Servicio en ejecución (activo {fmt_duration(st['service_uptime'])}). "
                               f"Motor: {ENGINE_ES.get(e['state'], (e['state'],))[0]}, "
                               f"PID {e['pid'] or '—'}, puerto local {e['port']}, "
                               f"reinicios automáticos: {e['restarts']}.")

    def set_disconnected(self) -> None:
        self.svc_state.setText("El servicio no está en ejecución.")

    def _add_excl(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Carpeta a excluir")
        if d:
            self.excl.addItem(os.path.normpath(d))

    def _save(self) -> None:
        changes = {"update_interval_hours": self.interval.value(),
                   "outdated_after_hours": self.outdated.value(),
                   "max_file_size_mb": self.maxsize.value(),
                   "scan_workers": self.workers.value(),
                   "scan_archives": self.archives.isChecked(),
                   "notifications": self.notify.isChecked(),
                   "proxy_host": self.proxy_host.text().strip(),
                   "proxy_port": self.proxy_port.value(),
                   "exclusions": [self.excl.item(i).text() for i in range(self.excl.count())]}
        self.ctx.admin("settings.set", {"changes": changes}, self.on_show)

    def _service(self, action: str) -> None:
        if action != "start" and not confirm(
                self, "Servicio", "Mientras el servicio esté detenido su equipo NO estará "
                "protegido. ¿Continuar?", danger=True):
            return
        self.ctx.service_control(action)

