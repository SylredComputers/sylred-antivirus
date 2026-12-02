"""Cliente IPC usado por la interfaz gráfica y por las acciones elevadas."""
from __future__ import annotations

import os
import socket
import threading
from typing import Any

from ..paths import ipc_address
from .protocol import encode, read_message

# CreateFile: el servidor solo puede IDENTIFICAR al cliente, nunca suplantarlo.
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000


class IpcError(Exception):
    """El servicio no está disponible."""


class RemoteError(Exception):
    def __init__(self, message: str, code: str = "error"):
        super().__init__(message)
        self.code = code


class _PipeTransport:
    def __init__(self, name: str, timeout: float):
        import pywintypes
        import win32file
        import win32pipe
        import winerror
        for _ in range(5):
            try:
                self.h = win32file.CreateFile(
                    name, win32file.GENERIC_READ | win32file.GENERIC_WRITE, 0, None,
                    win32file.OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, None)
                return
            except pywintypes.error as exc:
                if exc.winerror == winerror.ERROR_PIPE_BUSY:
                    try:
                        win32pipe.WaitNamedPipe(name, int(timeout * 1000))
                    except pywintypes.error:
                        pass
                    continue
                raise IpcError("El servicio de Sylred Antivirus no está en ejecución") from exc
        raise IpcError("El servicio está ocupado")

    def send(self, data: bytes) -> None:
        import win32file
        win32file.WriteFile(self.h, data)

    def read_exact(self, n: int) -> bytes:
        import win32file
        buf = b""
        while len(buf) < n:
            _, chunk = win32file.ReadFile(self.h, n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    def close(self) -> None:
        import win32file
        try:
            win32file.CloseHandle(self.h)
        except Exception:
            pass


class _UnixTransport:
    def __init__(self, path: str, timeout: float):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(timeout)
        try:
            self.s.connect(path)
        except OSError as exc:
            self.s.close()
            raise IpcError("El servicio de Sylred Antivirus no está en ejecución") from exc

    def send(self, data: bytes) -> None:
        self.s.sendall(data)

    def read_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    def close(self) -> None:
        self.s.close()


class IpcClient:
    def __init__(self, address: str | None = None, timeout: float = 60.0):
        self.address = address or ipc_address()
        self.timeout = timeout
        self._t = None
        self._lock = threading.Lock()

    def _connect(self):
        if os.name == "nt":
            return _PipeTransport(self.address, self.timeout)
        return _UnixTransport(self.address, self.timeout)

    def close(self) -> None:
        with self._lock:
            if self._t:
                self._t.close()
                self._t = None

    def call(self, cmd: str, **args: Any) -> Any:
        payload = encode({"cmd": cmd, "args": args})
        with self._lock:
            for attempt in range(2):
                try:
                    if self._t is None:
                        self._t = self._connect()
                    self._t.send(payload)
                    reply = read_message(self._t.read_exact)
                    break
                except IpcError:
                    raise
                except Exception as exc:
                    if self._t:
                        self._t.close()
                    self._t = None
                    if attempt == 1:
                        raise IpcError(f"Se perdió la conexión con el servicio: {exc}") from exc
        if not isinstance(reply, dict):
            raise IpcError("Respuesta no válida del servicio")
        if reply.get("ok"):
            return reply.get("data")
        raise RemoteError(reply.get("error", "Error desconocido"), reply.get("code", "error"))
