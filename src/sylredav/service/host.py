"""Arranque/parada del núcleo + servidor IPC, común a servicio y modo consola."""
from __future__ import annotations

import logging
import threading

from ..core.engine import AntivirusCore, DevOptions
from ..ipc.server import create_server
from ..logsetup import setup_logging
from ..paths import AppPaths, app_paths, ipc_address

log = logging.getLogger(__name__)


class ServiceHost:
    def __init__(self, paths: AppPaths | None = None, address: str | None = None,
                 dev: DevOptions | None = None, console: bool = False, bins=None):
        self.paths = paths or app_paths()
        self.paths.ensure()
        setup_logging(self.paths.logs_dir / "service.log", console=console)
        self.core = AntivirusCore(self.paths, bins=bins, dev=dev)
        self.server = create_server(self.core.handle, address or ipc_address())

    def start(self) -> None:
        self.core.start()
        self.server.start()
        log.info("Servicio listo; IPC en %s", getattr(self.server, "name",
                                                       getattr(self.server, "path", "")))

    def stop(self) -> None:
        try:
            self.server.stop()
        finally:
            self.core.stop()
        log.info("Servicio detenido")

    def run_until(self, stop: threading.Event) -> None:
        self.start()
        try:
            stop.wait()
        finally:
            self.stop()
