"""Iconos vectoriales propios (trazo 24x24) renderizados en el color del tema."""
from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_P = {
    "shield": '<path d="M12 2.8 4.5 5.6v6.1c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V5.6Z"/>',
    "shield_check": '<path d="M12 2.8 4.5 5.6v6.1c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V5.6Z"/>'
                    '<path d="m8.6 12.2 2.4 2.4 4.6-4.8"/>',
    "shield_alert": '<path d="M12 2.8 4.5 5.6v6.1c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V5.6Z"/>'
                    '<path d="M12 8v4.5"/><path d="M12 15.8v.2"/>',
    "dashboard": '<rect x="3.5" y="3.5" width="7" height="8" rx="1.5"/><rect x="13.5" y="3.5" width="7" '
                 'height="5" rx="1.5"/><rect x="13.5" y="11.5" width="7" height="9" rx="1.5"/>'
                 '<rect x="3.5" y="14.5" width="7" height="6" rx="1.5"/>',
    "scan": '<circle cx="11" cy="11" r="6.5"/><path d="m20.5 20.5-4.8-4.8"/>',
    "bolt": '<path d="M13 2.5 5 13.5h6l-1 8 8-11h-6Z"/>',
    "disk": '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3 14h18"/><path d="M16.5 16.6h.5"/>',
    "folder": '<path d="M3.5 7.5a2 2 0 0 1 2-2H10l2 2.2h6.5a2 2 0 0 1 2 2v7.8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2Z"/>',
    "usb": '<path d="M9 2.5h6v6H9Z"/><path d="M7.5 8.5h9v6a4.5 4.5 0 0 1-9 0Z"/><path d="M12 19v2.5"/>',
    "bug": '<rect x="7" y="7" width="10" height="13" rx="5"/><path d="M12 7v13"/><path d="M9.5 4.5 11 7m3.5-2.5L13 7"/>'
           '<path d="M3.5 12H7m10 0h3.5M4.5 18l3-1.5m12 1.5-3-1.5M4.5 7.5l3 1.5m12-1.5-3 1.5"/>',
    "box": '<path d="m12 2.8 8.3 4.6v9.2L12 21.2l-8.3-4.6V7.4Z"/><path d="m3.9 7.5 8.1 4.6 8.1-4.6"/>'
           '<path d="M12 12.1v9"/>',
    "refresh": '<path d="M20 11a8 8 0 0 0-14.4-4.6L4 8"/><path d="M4 3.5V8h4.5"/><path d="M4 13a8 8 0 0 0 '
               '14.4 4.6L20 16"/><path d="M20 20.5V16h-4.5"/>',
    "eye": '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "list": '<path d="M8.5 6.5h12M8.5 12h12m-12 5.5h12"/><path d="M4 6.5h.5M4 12h.5M4 17.5h.5"/>',
    "gear": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 '
            '1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 '
            '1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 '
            '0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 '
            '0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 '
            '1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/>',
    "stop": '<rect x="6" y="6" width="12" height="12" rx="2"/>',
    "trash": '<path d="M4 6.5h16"/><path d="M9 6.5V4.5h6v2"/><path d="M6.5 6.5l1 13.5h9l1-13.5"/>',
    "restore": '<path d="M3.5 12a8.5 8.5 0 1 0 2.5-6"/><path d="M3.5 3.5V8H8"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "server": '<rect x="3.5" y="4" width="17" height="7" rx="2"/><rect x="3.5" y="13" width="17" height="7" rx="2"/>'
              '<path d="M7 7.5h.5M7 16.5h.5"/>',
    "check": '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    "x": '<path d="M6 6l12 12M18 6 6 18"/>',
}


def _svg(name: str, color: str, width: float) -> bytes:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
            f'stroke="{color}" stroke-width="{width}" stroke-linecap="round" '
            f'stroke-linejoin="round">{_P[name]}</svg>').encode()


@lru_cache(maxsize=256)
def pixmap(name: str, color: str = "#E7EDF8", size: int = 20, width: float = 1.8) -> QPixmap:
    renderer = QSvgRenderer(QByteArray(_svg(name, color, width)))
    pm = QPixmap(size * 2, size * 2)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    renderer.render(p, QRectF(0, 0, size * 2, size * 2))
    p.end()
    pm.setDevicePixelRatio(2)
    return pm


def icon(name: str, color: str = "#E7EDF8", size: int = 20) -> QIcon:
    return QIcon(pixmap(name, color, size))


def app_icon(color: str = "#10B981") -> QIcon:
    ic = QIcon()
    for s in (16, 24, 32, 48, 64, 128, 256):
        ic.addPixmap(pixmap("shield_check", color, s, 2.2))
    return ic
