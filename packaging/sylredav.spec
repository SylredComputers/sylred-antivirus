# -*- mode: python ; coding: utf-8 -*-
# PyInstaller: genera dist\SylredAV\ con SylredAV.exe (GUI) y SylredAVService.exe (servicio).
# Modo carpeta (onedir): arranca más rápido y provoca menos falsos positivos que onefile.
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
ICON = os.path.join(ROOT, "assets", "sylredav.ico")
# build.ps1 genera este archivo a partir de packaging/version_info.template.txt
VERSION = os.path.join(ROOT, "build", "version_info.txt")

QT_EXCLUDES = [
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick",
    "PySide6.Qt3DCore", "PySide6.Qt3DRender", "PySide6.QtQuick", "PySide6.QtQml",
    "PySide6.QtMultimedia", "PySide6.QtCharts", "PySide6.QtDataVisualization",
    "PySide6.QtPdf", "PySide6.QtPdfWidgets", "PySide6.QtBluetooth", "PySide6.QtPositioning",
    "PySide6.QtSql", "PySide6.QtTest", "PySide6.QtDesigner", "PySide6.QtQuick3D",
    "tkinter", "unittest", "pydoc",
]

gui = Analysis(
    [os.path.join(ROOT, "run_gui.py")],
    pathex=[os.path.join(ROOT, "src")],
    hiddenimports=["win32com.shell.shell", "win32com.shell.shellcon"],
    excludes=QT_EXCLUDES,
    noarchive=False,
)
svc = Analysis(
    [os.path.join(ROOT, "run_service.py")],
    pathex=[os.path.join(ROOT, "src")],
    hiddenimports=["win32timezone", "win32serviceutil", "servicemanager", "win32event",
                   "win32job", "win32security", "ntsecuritycon",
                   "watchdog.observers.read_directory_changes"],
    excludes=QT_EXCLUDES + ["PySide6"],
    noarchive=False,
)

gui_pyz = PYZ(gui.pure)
svc_pyz = PYZ(svc.pure)

gui_exe = EXE(
    gui_pyz, gui.scripts, [], exclude_binaries=True, name="SylredAV",
    console=False, icon=ICON, version=VERSION, uac_admin=False, upx=False,
)
svc_exe = EXE(
    svc_pyz, svc.scripts, [], exclude_binaries=True, name="SylredAVService",
    console=True, icon=ICON, version=VERSION, uac_admin=False, upx=False,
)

coll = COLLECT(
    gui_exe, gui.binaries, gui.datas,
    svc_exe, svc.binaries, svc.datas,
    strip=False, upx=False, name="SylredAV",
)
