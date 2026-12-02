"""Punto de entrada de SylredAV.exe (interfaz gráfica, sin privilegios)."""
from __future__ import annotations

import argparse
import getpass
import logging
import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QApplication

from .. import APP_ID, APP_NAME
from ..logsetup import setup_logging
from ..paths import user_dir


def _instance_key() -> str:
    try:
        user = getpass.getuser()
    except Exception:
        user = "user"
    return f"{APP_ID}-GUI-{user}"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    p = argparse.ArgumentParser(prog="SylredAV")
    p.add_argument("--tray", action="store_true", help="iniciar minimizado en la bandeja")
    p.add_argument("--admin-action")
    p.add_argument("--args", default="")
    p.add_argument("--ipc", help=argparse.SUPPRESS)
    a = p.parse_args(argv)

    if a.admin_action:
        from .elevation import admin_action_main
        return admin_action_main(a.admin_action, a.args)

    setup_logging(user_dir() / "logs" / "gui.log")
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv[:1])
    app.setApplicationName(APP_NAME)
    app.setQuitOnLastWindowClosed(False)

    # Instancia única por usuario: si ya está abierta, se le pide que se muestre
    key = _instance_key()
    sock = QLocalSocket()
    sock.connectToServer(key)
    if sock.waitForConnected(300):
        sock.write(b"show")
        sock.flush()
        sock.waitForBytesWritten(300)
        return 0
    QLocalServer.removeServer(key)
    server = QLocalServer()
    server.listen(key)

    from .main_window import MainWindow
    from .theme import apply
    apply(app)
    win = MainWindow(a.ipc, start_hidden=a.tray)

    def on_conn():
        c = server.nextPendingConnection()
        if c:
            c.waitForReadyRead(300)
            win.show_normal()
            c.disconnectFromServer()
    server.newConnection.connect(on_conn)
    logging.getLogger(__name__).info("Interfaz iniciada")
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
