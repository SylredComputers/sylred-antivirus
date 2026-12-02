"""Componentes visuales reutilizables."""
from __future__ import annotations

import datetime as dt
import math

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (QAbstractItemView, QFrame, QHBoxLayout, QHeaderView, QLabel,
                               QMessageBox, QPushButton, QSizePolicy, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from . import icons
from .theme import C, LEVEL_COLOR


def fmt_time(ts: float | None) -> str:
    if not ts:
        return "—"
    return dt.datetime.fromtimestamp(ts).strftime("%d/%m/%Y %H:%M")


def fmt_iso(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return dt.datetime.fromisoformat(iso).astimezone().strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return iso


def fmt_duration(sec: float) -> str:
    sec = int(sec)
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h:d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def fmt_bytes(n: int) -> str:
    v = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or unit == "TB":
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return str(n)


def label(text: str = "", obj: str | None = None, wrap: bool = False) -> QLabel:
    lb = QLabel(text)
    if obj:
        lb.setObjectName(obj)
    lb.setWordWrap(wrap)
    lb.setTextInteractionFlags(Qt.TextSelectableByMouse)
    return lb


def button(text: str, icon_name: str | None = None, obj: str | None = None,
           color: str | None = None) -> QPushButton:
    b = QPushButton(text)
    if obj:
        b.setObjectName(obj)
    if icon_name:
        b.setIcon(icons.icon(icon_name, color or ("#FFFFFF" if obj == "Primary" else C["text"]), 18))
    b.setCursor(Qt.PointingHandCursor)
    return b


class Tile(QPushButton):
    """Botón grande con icono, título y descripción que se ajusta al ancho."""

    def __init__(self, title: str, desc: str, icon_name: str):
        super().__init__()
        self.setObjectName("Tile")
        self.setCursor(Qt.PointingHandCursor)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(12)
        ic = QLabel()
        ic.setPixmap(icons.pixmap(icon_name, C["primary"], 24))
        ic.setAttribute(Qt.WA_TransparentForMouseEvents)
        lay.addWidget(ic, 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(2)
        t = QLabel(title)
        t.setObjectName("TileTitle")
        col.addWidget(t)
        if desc:
            d = QLabel(desc)
            d.setObjectName("TileDesc")
            d.setWordWrap(True)
            col.addWidget(d)
        for w in (t,) + ((d,) if desc else ()):
            w.setAttribute(Qt.WA_TransparentForMouseEvents)
        lay.addLayout(col, 1)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)


class Card(QFrame):
    def __init__(self, parent: QWidget | None = None, padding: int = 18):
        super().__init__(parent)
        self.setObjectName("Card")
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(padding, padding, padding, padding)
        self.lay.setSpacing(8)


class StatCard(Card):
    def __init__(self, title: str, icon_name: str):
        super().__init__()
        head = QHBoxLayout()
        self.ic = QLabel()
        self.ic.setPixmap(icons.pixmap(icon_name, C["muted"], 18))
        head.addWidget(self.ic)
        head.addWidget(label(title, "CardTitle"))
        head.addStretch()
        self.lay.addLayout(head)
        self.value = label("—", "CardValue")
        self.sub = label("", "Muted", wrap=True)
        self.lay.addWidget(self.value)
        self.lay.addWidget(self.sub)
        self.lay.addStretch()
        self.setMinimumHeight(118)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)

    def set(self, value: str, sub: str = "", color: str | None = None) -> None:
        self.value.setText(value)
        self.value.setStyleSheet(f"color: {color};" if color else "")
        self.sub.setText(sub)


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str = ""):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 6)
        lay.setSpacing(2)
        lay.addWidget(label(title, "PageTitle"))
        if subtitle:
            lay.addWidget(label(subtitle, "PageSub", wrap=True))


class Banner(QFrame):
    def __init__(self):
        super().__init__()
        self.setObjectName("Banner")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        self.ic = QLabel()
        self.text = label("", wrap=True)
        lay.addWidget(self.ic)
        lay.addWidget(self.text, 1)
        self.action = button("")
        self.action.hide()
        lay.addWidget(self.action)
        self.hide()

    def show_message(self, level: str, text: str, action: str | None = None) -> None:
        color = LEVEL_COLOR.get(level, C["info"])
        self.setStyleSheet(f"QFrame#Banner {{ background: {color}22; border: 1px solid {color}; }}")
        self.ic.setPixmap(icons.pixmap("shield_alert" if level != "info" else "eye", color, 20))
        self.text.setText(text)
        if action:
            self.action.setText(action)
            self.action.show()
        else:
            self.action.hide()
        self.show()


class ShieldHero(QWidget):
    """Escudo animado: color según estado y anillo giratorio durante análisis."""

    def __init__(self):
        super().__init__()
        self.setFixedSize(150, 150)
        self.level = "unknown"
        self.busy = False
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(33)

    def set_state(self, level: str, busy: bool) -> None:
        self.level, self.busy = level, busy
        self.update()

    def _tick(self) -> None:
        self._phase = (self._phase + 0.035) % (2 * math.pi)
        self.update()

    def paintEvent(self, _):  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        color = QColor(LEVEL_COLOR.get(self.level, C["muted"]))
        cx, cy, r = 75, 75, 64
        # halo pulsante
        glow = QColor(color)
        glow.setAlpha(int(28 + 22 * (1 + math.sin(self._phase * 2)) / 2))
        p.setPen(Qt.NoPen)
        p.setBrush(glow)
        p.drawEllipse(QPointF(cx, cy), r + 4, r + 4)
        p.setBrush(QColor(C["surface"]))
        p.drawEllipse(QPointF(cx, cy), r - 6, r - 6)
        ring = QPen(QColor(C["border"]), 6)
        p.setPen(ring)
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(QPointF(cx, cy), r - 6, r - 6)
        arc = QPen(color, 6)
        arc.setCapStyle(Qt.RoundCap)
        p.setPen(arc)
        rect = QRectF(cx - r + 6, cy - r + 6, 2 * r - 12, 2 * r - 12)
        if self.busy:
            p.drawArc(rect, int(-math.degrees(self._phase * 2) * 16), 90 * 16)
        else:
            p.drawArc(rect, 90 * 16, -360 * 16)
        # escudo
        s = 1.9
        path = QPainterPath()
        ox, oy = cx - 12 * s, cy - 12.5 * s
        pts = [(12, 2.8), (4.5, 5.6), (4.5, 11.7)]
        path.moveTo(ox + pts[0][0] * s, oy + pts[0][1] * s)
        path.lineTo(ox + pts[1][0] * s, oy + pts[1][1] * s)
        path.lineTo(ox + pts[2][0] * s, oy + pts[2][1] * s)
        path.cubicTo(ox + 4.5 * s, oy + 16.3 * s, ox + 7.7 * s, oy + 20.1 * s, ox + 12 * s, oy + 21.2 * s)
        path.cubicTo(ox + 16.3 * s, oy + 20.1 * s, ox + 19.5 * s, oy + 16.3 * s, ox + 19.5 * s, oy + 11.7 * s)
        path.lineTo(ox + 19.5 * s, oy + 5.6 * s)
        path.closeSubpath()
        fill = QColor(color)
        fill.setAlpha(60)
        p.setBrush(fill)
        p.setPen(QPen(color, 2.4))
        p.drawPath(path)
        p.setPen(QPen(QColor("#FFFFFF"), 3.2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        if self.level == "protected":
            p.drawPolyline([QPointF(ox + 8.6 * s, oy + 12.2 * s), QPointF(ox + 11 * s, oy + 14.6 * s),
                            QPointF(ox + 15.6 * s, oy + 9.8 * s)])
        elif self.level in ("warning", "danger"):
            p.drawLine(QPointF(ox + 12 * s, oy + 8 * s), QPointF(ox + 12 * s, oy + 12.8 * s))
            p.drawPoint(QPointF(ox + 12 * s, oy + 16 * s))
        p.end()


def make_table(headers: list[str], stretch_col: int = 1) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setAlternatingRowColors(False)
    t.setShowGrid(False)
    t.setWordWrap(False)
    hh = t.horizontalHeader()
    for i in range(len(headers)):
        hh.setSectionResizeMode(i, QHeaderView.Stretch if i == stretch_col
                                else QHeaderView.ResizeToContents)
    return t


def fill_table(t: QTableWidget, rows: list[list], keys: list | None = None,
               colors: dict[int, list] | None = None) -> None:
    selected = {i.row() for i in t.selectedIndexes()}
    sel_keys = {t.item(r, 0).data(Qt.UserRole) for r in selected if t.item(r, 0)}
    t.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            it = QTableWidgetItem(str(val))
            it.setToolTip(str(val))
            if c == 0 and keys:
                it.setData(Qt.UserRole, keys[r])
            if colors and c in colors and colors[c][r]:
                it.setForeground(QColor(colors[c][r]))
            t.setItem(r, c, it)
    if keys:
        for r, k in enumerate(keys):
            if k in sel_keys:
                t.selectRow(r)


def selected_keys(t: QTableWidget) -> list:
    rows = sorted({i.row() for i in t.selectedIndexes()})
    return [t.item(r, 0).data(Qt.UserRole) for r in rows if t.item(r, 0)]


def confirm(parent: QWidget, title: str, text: str, danger: bool = False,
            ok_text: str = "Aceptar") -> bool:
    box = QMessageBox(parent)
    box.setWindowTitle(title)
    box.setText(text)
    box.setIcon(QMessageBox.Warning if danger else QMessageBox.Question)
    ok = box.addButton(ok_text, QMessageBox.AcceptRole)
    if danger:
        ok.setObjectName("Danger")
    box.addButton("Cancelar", QMessageBox.RejectRole)
    box.exec()
    return box.clickedButton() is ok


def info(parent: QWidget, title: str, text: str, error: bool = False) -> None:
    (QMessageBox.critical if error else QMessageBox.information)(parent, title, text)
