"""Comunicación asíncrona GUI <-> servicio (nunca bloquea la interfaz)."""
from __future__ import annotations

import logging
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, QThread, QThreadPool, Signal, Slot

from ..ipc.client import IpcClient, IpcError, RemoteError

log = logging.getLogger(__name__)


class _Signals(QObject):
    done = Signal(object)
    failed = Signal(str, str)


class _Call(QRunnable):
    def __init__(self, address: str | None, cmd: str, args: dict):
        super().__init__()
        self.address, self.cmd, self.args = address, cmd, args
        self.signals = _Signals()

    def run(self) -> None:
        client = IpcClient(self.address, timeout=120)
        try:
            self.signals.done.emit(client.call(self.cmd, **self.args))
        except RemoteError as exc:
            self.signals.failed.emit(str(exc), exc.code)
        except IpcError as exc:
            self.signals.failed.emit(str(exc), "unavailable")
        except Exception as exc:  # pragma: no cover
            log.exception("Error IPC")
            self.signals.failed.emit(str(exc), "internal")
        finally:
            client.close()


class Poller(QThread):
    """Consulta periódica del estado y de eventos nuevos."""
    status = Signal(dict)
    events = Signal(list)
    connection = Signal(bool)

    def __init__(self, address: str | None, interval_ms: int = 1000):
        super().__init__()
        self.address, self.interval_ms = address, interval_ms
        self._running = True
        self.last_event = -1
        self.fast = False

    def stop(self) -> None:
        self._running = False
        self.wait(3000)

    def run(self) -> None:
        client = IpcClient(self.address, timeout=15)
        connected: bool | None = None
        while self._running:
            try:
                st = client.call("status")
                if connected is not True:
                    connected = True
                    self.connection.emit(True)
                self.status.emit(st)
                evs = client.call("events.since", id=max(0, self.last_event))
                if self.last_event < 0:  # primer contacto: no notificar eventos antiguos
                    self.last_event = max([e["id"] for e in evs], default=0)
                elif evs:
                    self.last_event = evs[-1]["id"]
                    self.events.emit(evs)
            except (IpcError, RemoteError, OSError):
                client.close()
                if connected is not False:
                    connected = False
                    self.connection.emit(False)
            running_scan = self.fast
            self.msleep(500 if running_scan else self.interval_ms)
        client.close()


class Bridge(QObject):
    def __init__(self, address: str | None = None):
        super().__init__()
        self.address = address
        self.pool = QThreadPool.globalInstance()
        self._pending: set = set()

    def call(self, cmd: str, on_ok: Callable[[Any], None] | None = None,
             on_err: Callable[[str, str], None] | None = None, **args: Any) -> None:
        job = _Call(self.address, cmd, args)
        self._pending.add(job.signals)

        @Slot(object)
        def ok(data):
            self._pending.discard(job.signals)
            if on_ok:
                on_ok(data)

        @Slot(str, str)
        def err(msg, code):
            self._pending.discard(job.signals)
            if on_err:
                on_err(msg, code)

        job.signals.done.connect(ok)
        job.signals.failed.connect(err)
        self.pool.start(job)
