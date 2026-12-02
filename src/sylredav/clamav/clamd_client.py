"""Cliente del protocolo de clamd (TCP 127.0.0.1).

Usa comandos con prefijo 'z' (terminados en NUL), sesiones IDSESSION para
reutilizar la conexión y INSTREAM como alternativa cuando clamd no puede abrir
la ruta (p. ej. nombres Unicode problemáticos en Windows).
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

CHUNK = 64 * 1024


class Verdict(str, Enum):
    CLEAN = "clean"
    INFECTED = "infected"
    ERROR = "error"


@dataclass
class ScanResult:
    path: str
    verdict: Verdict
    signature: str | None = None
    error: str | None = None


class ClamdError(Exception):
    pass


def parse_reply(reply: str, path: str) -> ScanResult:
    """Interpreta 'ruta: OK', 'ruta: Firma FOUND' o 'ruta: motivo ERROR'."""
    reply = reply.strip("\x00\r\n ")
    if reply.endswith(" FOUND"):
        body = reply[: -len(" FOUND")]
        _, sep, sig = body.rpartition(": ")
        return ScanResult(path, Verdict.INFECTED, signature=(sig if sep else body).strip())
    if reply.endswith(": OK"):
        return ScanResult(path, Verdict.CLEAN)
    if reply.endswith(" ERROR"):
        body = reply[: -len(" ERROR")]
        # El mensaje de error puede contener ": "; se elimina la ruta conocida
        for prefix in (f"{path}: ", "stream: "):
            if body.startswith(prefix):
                return ScanResult(path, Verdict.ERROR, error=body[len(prefix):].strip())
        return ScanResult(path, Verdict.ERROR, error=body.strip())
    return ScanResult(path, Verdict.ERROR, error=f"Respuesta inesperada: {reply[:200]}")


class _Conn:
    def __init__(self, host: str, port: int, timeout: float):
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as exc:
            raise ClamdError(f"No se puede conectar con clamd ({host}:{port}): {exc}") from exc
        self._buf = b""

    def send(self, data: bytes) -> None:
        try:
            self.sock.sendall(data)
        except OSError as exc:
            raise ClamdError(f"Error enviando a clamd: {exc}") from exc

    def read_reply(self) -> str:
        while b"\x00" not in self._buf:
            try:
                chunk = self.sock.recv(4096)
            except OSError as exc:
                raise ClamdError(f"Error leyendo de clamd: {exc}") from exc
            if not chunk:
                if self._buf:
                    break
                raise ClamdError("clamd cerró la conexión")
            self._buf += chunk
        msg, _, self._buf = self._buf.partition(b"\x00")
        return msg.decode("utf-8", errors="replace")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class ClamdClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 3310, timeout: float = 30.0):
        self.host, self.port, self.timeout = host, port, timeout

    def _simple(self, cmd: str, timeout: float | None = None) -> str:
        c = _Conn(self.host, self.port, timeout or self.timeout)
        try:
            c.send(f"z{cmd}\x00".encode())
            return c.read_reply()
        finally:
            c.close()

    def ping(self, timeout: float = 3.0) -> bool:
        try:
            return self._simple("PING", timeout) == "PONG"
        except ClamdError:
            return False

    def version(self) -> str:
        """Ej.: 'ClamAV 1.5.4/27830/Mon Nov 17 08:25:02 2026'."""
        return self._simple("VERSION")

    def reload(self) -> str:
        return self._simple("RELOAD")

    def shutdown(self) -> None:
        try:
            self._simple("SHUTDOWN", 5)
        except ClamdError:
            pass

    def session(self) -> "ClamdSession":
        return ClamdSession(self)

    def instream(self, path: Path) -> ScanResult:
        c = _Conn(self.host, self.port, max(self.timeout, 120))
        try:
            return _instream(c, path)
        finally:
            c.close()


def _instream(c: _Conn, path: Path) -> ScanResult:
    c.send(b"zINSTREAM\x00")
    try:
        with open(path, "rb") as f:
            while chunk := f.read(CHUNK):
                c.send(struct.pack("!L", len(chunk)) + chunk)
    except OSError as exc:
        c.send(struct.pack("!L", 0))
        c.read_reply()
        return ScanResult(str(path), Verdict.ERROR, error=f"No se puede leer: {exc.strerror}")
    c.send(struct.pack("!L", 0))
    reply = c.read_reply()
    if "INSTREAM size limit exceeded" in reply:
        return ScanResult(str(path), Verdict.ERROR, error="Supera el tamaño máximo de análisis")
    return parse_reply(reply, str(path))


class ClamdSession:
    """Sesión persistente (IDSESSION). Una por hilo de trabajo."""

    def __init__(self, client: ClamdClient):
        self.client = client
        self._conn: _Conn | None = None
        self._id = 0

    def __enter__(self) -> "ClamdSession":
        self._open()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _open(self) -> None:
        self._conn = _Conn(self.client.host, self.client.port, max(self.client.timeout, 180))
        self._conn.send(b"zIDSESSION\x00")
        self._id = 0

    def close(self) -> None:
        if self._conn:
            try:
                self._conn.send(b"zEND\x00")
            except ClamdError:
                pass
            self._conn.close()
            self._conn = None

    def scan(self, path: Path) -> ScanResult:
        """Analiza un archivo. Si clamd no puede abrirlo por ruta, se envía por INSTREAM."""
        for attempt in range(2):
            try:
                if self._conn is None:
                    self._open()
                if self._conn is None:
                    raise ClamdError("Sin conexión con clamd")
                self._conn.send(f"zSCAN {path}\x00".encode("utf-8"))
                self._id += 1
                reply = self._conn.read_reply()
                # formato de sesión: "<id>: <ruta>: <resultado>"
                head, sep, rest = reply.partition(": ")
                if sep and head.isdigit():
                    reply = rest
                result = parse_reply(reply, str(path))
                break
            except ClamdError:
                self.close()
                if attempt == 1:
                    raise
        if result.verdict is Verdict.ERROR and result.error and any(
                k in result.error for k in ("lstat", "Can't open", "Access denied",
                                            "File path check failure", "Can't access")):
            # Reintento leyendo el archivo nosotros (servicio como SYSTEM)
            try:
                return self.client.instream(path)
            except ClamdError:
                return result
        return result
