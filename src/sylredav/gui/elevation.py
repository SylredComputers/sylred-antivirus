"""Acciones que requieren autorización de administrador (UAC).

La interfaz se ejecuta SIN privilegios. Para restaurar o eliminar desde la
cuarentena, ignorar amenazas o cambiar la configuración, se lanza una copia de
SylredAV.exe elevada con --admin-action. El servicio comprueba en el token de esa
conexión que el proceso está realmente elevado antes de ejecutar la operación.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import threading
from typing import Callable

from ..paths import install_dir, is_frozen

ADMIN_CANCELLED = 1223  # ERROR_CANCELLED: el usuario rechazó el aviso de UAC


def _self_command() -> tuple[str, list[str]]:
    if is_frozen():
        return sys.executable, []
    return sys.executable, [str(install_dir() / "run_gui.py")]


def encode_args(args: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(args).encode()).decode()


def decode_args(text: str) -> dict:
    data = json.loads(base64.urlsafe_b64decode(text.encode()).decode())
    if not isinstance(data, dict):
        raise ValueError("argumentos no válidos")
    return data


def _shell_execute_runas(exe: str, params: str) -> int:
    import win32con
    import win32event
    import win32process
    from win32com.shell import shell, shellcon
    try:
        info = shell.ShellExecuteEx(fMask=shellcon.SEE_MASK_NOCLOSEPROCESS, lpVerb="runas",
                                    lpFile=exe, lpParameters=params,
                                    nShow=win32con.SW_HIDE)
    except Exception as exc:
        if getattr(exc, "winerror", None) == ADMIN_CANCELLED:
            return ADMIN_CANCELLED
        raise
    h = info["hProcess"]
    win32event.WaitForSingleObject(h, win32event.INFINITE)
    return win32process.GetExitCodeProcess(h)


def _quote(a: str) -> str:
    return subprocess.list2cmdline([a])


def run_admin_action(cmd: str, args: dict, done: Callable[[int], None]) -> None:
    """Ejecuta 'cmd' con elevación en segundo plano; done(código) 0 = correcto."""
    def worker() -> None:
        if os.name != "nt":
            # Desarrollo en Linux: sin UAC; el servicio decide por UID
            from ..ipc.client import IpcClient
            try:
                IpcClient().call(cmd, **args)
                done(0)
            except Exception:
                done(2)
            return
        exe, pre = _self_command()
        params = " ".join(_quote(x) for x in pre + ["--admin-action", cmd,
                                                    "--args", encode_args(args)])
        try:
            done(_shell_execute_runas(exe, params))
        except Exception:
            done(3)
    threading.Thread(target=worker, daemon=True).start()


def run_service_control(action: str, done: Callable[[int], None]) -> None:
    """Inicia/detiene/reinicia el servicio con elevación (SylredAVService.exe)."""
    def worker() -> None:
        if os.name != "nt":
            done(2)
            return
        exe = str(install_dir() / "SylredAVService.exe")
        try:
            done(_shell_execute_runas(exe, f"--{action}"))
        except Exception:
            done(3)
    threading.Thread(target=worker, daemon=True).start()


def admin_action_main(cmd: str, args_b64: str) -> int:
    """Se ejecuta en el proceso elevado."""
    from ..ipc.client import IpcClient, IpcError, RemoteError
    allowed = {"quarantine.restore", "quarantine.delete", "threats.delete", "threats.ignore",
               "settings.set", "engine.restart"}
    if cmd not in allowed:
        return 4
    try:
        args = decode_args(args_b64)
        IpcClient().call(cmd, **args)
        return 0
    except (RemoteError, IpcError, ValueError) as exc:
        from PySide6.QtWidgets import QApplication, QMessageBox
        app = QApplication.instance() or QApplication(sys.argv)
        QMessageBox.critical(None, "Sylred Antivirus", f"No se pudo completar la operación:\n{exc}")
        del app
        return 1
