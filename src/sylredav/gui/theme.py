"""Tema oscuro corporativo."""
from __future__ import annotations

C = {
    "bg": "#0A101E",
    "sidebar": "#0D1526",
    "surface": "#121B30",
    "surface2": "#18233D",
    "border": "#22304F",
    "text": "#E7EDF8",
    "muted": "#8D9DBA",
    "primary": "#3B82F6",
    "primary_h": "#5B97F8",
    "ok": "#10B981",
    "warn": "#F59E0B",
    "danger": "#EF4444",
    "info": "#38BDF8",
}

LEVEL_COLOR = {"protected": C["ok"], "warning": C["warn"], "danger": C["danger"],
               "unknown": C["muted"], "success": C["ok"], "error": C["danger"],
               "info": C["info"]}

QSS = f"""
* {{ font-family: "Segoe UI", "Inter", "Noto Sans", sans-serif; font-size: 10pt; color: {C['text']}; }}
QMainWindow, QWidget#Root, QStackedWidget, QWidget#PageBody {{ background: {C['bg']}; }}
QScrollArea > QWidget > QWidget#PageBody {{ background: {C['bg']}; }}
QPushButton#Tile QLabel {{ background: transparent; }}
QLabel#TileTitle {{ font-size: 11pt; font-weight: 700; }}
QLabel#TileDesc {{ color: {C['muted']}; font-size: 9pt; }}
QWidget#Sidebar {{ background: {C['sidebar']}; border-right: 1px solid {C['border']}; }}
QLabel#Brand {{ font-size: 13pt; font-weight: 700; }}
QLabel#BrandSub {{ color: {C['muted']}; font-size: 8.5pt; }}
QPushButton#Nav {{
    background: transparent; border: none; border-radius: 10px; padding: 10px 14px;
    text-align: left; color: {C['muted']}; font-size: 10.5pt;
}}
QPushButton#Nav:hover {{ background: {C['surface']}; color: {C['text']}; }}
QPushButton#Nav:checked {{ background: {C['surface2']}; color: {C['text']};
    border-left: 3px solid {C['primary']}; }}
QLabel#PageTitle {{ font-size: 18pt; font-weight: 700; }}
QLabel#PageSub {{ color: {C['muted']}; }}
QLabel#Muted {{ color: {C['muted']}; }}
QLabel#CardTitle {{ color: {C['muted']}; font-size: 9pt; font-weight: 600;
    text-transform: uppercase; letter-spacing: 1px; }}
QLabel#CardValue {{ font-size: 15pt; font-weight: 700; }}
QLabel#HeroTitle {{ font-size: 22pt; font-weight: 800; }}
QFrame#Card {{ background: {C['surface']}; border: 1px solid {C['border']}; border-radius: 14px; }}
QFrame#Banner {{ border-radius: 10px; }}
QPushButton {{
    background: {C['surface2']}; border: 1px solid {C['border']}; border-radius: 9px;
    padding: 8px 16px; font-weight: 600;
}}
QPushButton:hover {{ border-color: {C['primary']}; }}
QPushButton:disabled {{ color: #55637F; border-color: {C['border']}; }}
QPushButton#Primary {{ background: {C['primary']}; border: none; color: white; }}
QPushButton#Primary:hover {{ background: {C['primary_h']}; }}
QPushButton#Primary:disabled {{ background: #2A3B5E; color: #8090B0; }}
QPushButton#Danger {{ background: transparent; border: 1px solid {C['danger']}; color: {C['danger']}; }}
QPushButton#Danger:hover {{ background: {C['danger']}; color: white; }}
QPushButton#Tile {{
    background: {C['surface']}; border: 1px solid {C['border']}; border-radius: 14px;
    padding: 16px; text-align: left; font-size: 11pt;
}}
QPushButton#Tile:hover {{ border-color: {C['primary']}; background: {C['surface2']}; }}
QProgressBar {{ background: {C['surface2']}; border: none; border-radius: 6px; height: 12px;
    text-align: center; color: transparent; }}
QProgressBar::chunk {{ border-radius: 6px;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {C['primary']}, stop:1 {C['info']}); }}
QTableWidget, QListWidget, QPlainTextEdit, QTextEdit {{
    background: {C['surface']}; border: 1px solid {C['border']}; border-radius: 10px;
    gridline-color: {C['border']}; selection-background-color: #24406F;
}}
QHeaderView::section {{ background: {C['surface2']}; color: {C['muted']}; border: none;
    border-bottom: 1px solid {C['border']}; padding: 8px; font-weight: 600; }}
QTableWidget::item {{ padding: 6px; }}
QLineEdit, QSpinBox, QComboBox {{
    background: {C['surface2']}; border: 1px solid {C['border']}; border-radius: 8px; padding: 6px 10px;
}}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {{ border-color: {C['primary']}; }}
QComboBox QAbstractItemView {{ background: {C['surface2']}; selection-background-color: {C['primary']}; }}
QCheckBox::indicator {{ width: 18px; height: 18px; border-radius: 5px; border: 1px solid {C['border']};
    background: {C['surface2']}; }}
QCheckBox::indicator:checked {{ background: {C['primary']}; border-color: {C['primary']}; }}
QTabWidget::pane {{ border: none; }}
QTabBar::tab {{ background: transparent; color: {C['muted']}; padding: 8px 16px; border: none;
    border-bottom: 2px solid transparent; font-weight: 600; }}
QTabBar::tab:selected {{ color: {C['text']}; border-bottom-color: {C['primary']}; }}
QScrollBar:vertical {{ background: transparent; width: 10px; }}
QScrollBar::handle:vertical {{ background: {C['border']}; border-radius: 5px; min-height: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
QScrollArea {{ border: none; background: transparent; }}
QToolTip {{ background: {C['surface2']}; border: 1px solid {C['border']}; padding: 6px; }}
QMessageBox {{ background: {C['surface']}; }}
QMenu {{ background: {C['surface']}; border: 1px solid {C['border']}; padding: 6px; }}
QMenu::item {{ padding: 6px 20px; border-radius: 6px; }}
QMenu::item:selected {{ background: {C['primary']}; }}
"""


def apply(app) -> None:
    from PySide6.QtGui import QColor, QPalette
    pal = QPalette()
    for role, color in ((QPalette.Window, C["bg"]), (QPalette.Base, C["surface"]),
                        (QPalette.AlternateBase, C["surface2"]), (QPalette.Button, C["surface2"]),
                        (QPalette.Text, C["text"]), (QPalette.WindowText, C["text"]),
                        (QPalette.ButtonText, C["text"]), (QPalette.Highlight, C["primary"]),
                        (QPalette.ToolTipBase, C["surface2"]), (QPalette.ToolTipText, C["text"]),
                        (QPalette.PlaceholderText, C["muted"])):
        pal.setColor(role, QColor(color))
    app.setPalette(pal)
    import tempfile
    from pathlib import Path
    check = Path(tempfile.gettempdir()) / "sylredav-check.svg"
    try:
        check.write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
                         'stroke="white" stroke-width="3.2" stroke-linecap="round" '
                         'stroke-linejoin="round"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>')
        extra = ("QCheckBox::indicator:checked {{ image: url(%s); }}"
                 % check.as_posix()).replace("{{", "{").replace("}}", "}")
    except OSError:
        extra = ""
    app.setStyleSheet(QSS + extra)
