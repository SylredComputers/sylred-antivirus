"""Punto de entrada de SylredAVService.exe.

  SylredAVService.exe                 (lo usa el SCM) ejecuta el servicio
  SylredAVService.exe --init          crea carpetas, permisos y configuración
  SylredAVService.exe --install       registra el servicio (inicio automático)
  SylredAVService.exe --remove        detiene y elimina el servicio
  SylredAVService.exe --start|--stop|--restart|--status
  SylredAVService.exe --console       ejecuta en primer plano (diagnóstico)
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading

from ..paths import app_paths, is_frozen, locate_clamav


def _init() -> int:
    from ..clamav import confgen
    from ..settings import SettingsStore
    from ..winplat.security import harden_directory
    paths = app_paths()
    paths.ensure()
    harden_directory(paths.root)
    harden_directory(paths.quarantine_dir)
    settings = SettingsStore(paths.settings_file)
    bins = locate_clamav()
    confgen.write_configs(paths, bins, settings.current, settings.current.clamd_port)
    print(f"Datos inicializados en {paths.root}")
    return 0


def _console() -> int:
    from .host import ServiceHost
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *a: stop.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *a: stop.set())
    ServiceHost(console=True).run_until(stop)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if os.name == "nt" and is_frozen() and not argv:
        from .winservice import run_dispatcher
        run_dispatcher()
        return 0
    p = argparse.ArgumentParser(prog="SylredAVService")
    g = p.add_mutually_exclusive_group(required=True)
    for opt in ("init", "install", "remove", "start", "stop", "restart", "status", "console"):
        g.add_argument(f"--{opt}", action="store_true")
    a = p.parse_args(argv)
    if a.init:
        return _init()
    if a.console:
        return _console()
    if os.name != "nt":
        print("La gestión del servicio solo está disponible en Windows", file=sys.stderr)
        return 2
    from . import winservice
    if a.install:
        if not is_frozen():
            print("Instale el servicio desde la versión compilada (SylredAVService.exe)")
            return 2
        winservice.install(sys.executable)
        print("Servicio instalado")
    elif a.remove:
        winservice.remove()
        print("Servicio eliminado")
    elif a.start:
        winservice.start()
    elif a.stop:
        winservice.stop()
    elif a.restart:
        winservice.stop()
        winservice.start()
    elif a.status:
        print(winservice.query())
    return 0


if __name__ == "__main__":
    sys.exit(main())
