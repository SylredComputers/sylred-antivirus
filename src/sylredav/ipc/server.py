"""Servidor IPC del servicio.

Windows: tubería con nombre \\\\.\\pipe\\SylredAV
  * DACL: SYSTEM y Administradores control total, usuarios autenticados lectura/
    escritura, acceso de red denegado y PIPE_REJECT_REMOTE_CLIENTS.
  * FILE_FLAG_FIRST_PIPE_INSTANCE impide que otro proceso suplante la tubería.
  * La identidad del cliente se obtiene del token (ImpersonateNamedPipeClient):
    las operaciones privilegiadas solo se aceptan de procesos elevados (UAC).
POSIX (desarrollo/pruebas): socket UNIX con SO_PEERCRED.
"""
from __future__ import annotations

import logging
import os
import socket
import struct
import threading
from typing import Callable

from ..core.engine import AccessDenied, ClientIdentity, CommandError
from .protocol import ProtocolError, encode, parse_request, read_message

log = logging.getLogger(__name__)

Handler = Callable[[str, dict, ClientIdentity], object]
PIPE_SDDL = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
MAX_CLIENTS = 32


def _dispatch(handler: Handler, msg: object, who: ClientIdentity) -> bytes:
    try:
        cmd, args = parse_request(msg)
        data = handler(cmd, args, who)
        return encode({"ok": True, "data": data})
    except AccessDenied as exc:
        return encode({"ok": False, "code": "access_denied", "error": str(exc)})
    except (CommandError, ProtocolError) as exc:
        return encode({"ok": False, "code": "error", "error": str(exc)})
    except Exception:
        log.exception("Error interno procesando petición IPC")
        return encode({"ok": False, "code": "internal", "error": "Error interno del servicio"})


class _Base:
    def __init__(self, handler: Handler):
        self.handler = handler
        self._stop = threading.Event()
        self._sem = threading.BoundedSemaphore(MAX_CLIENTS)
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self.serve, name="ipc-server", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake()
        if self._thread:
            self._thread.join(timeout=10)

    def _wake(self) -> None:
        pass

    def serve(self) -> None:
        raise NotImplementedError


class UnixSocketServer(_Base):
    def __init__(self, handler: Handler, path: str,
                 identify: Callable[[socket.socket], ClientIdentity] | None = None):
        super().__init__(handler)
        self.path = path
        self.identify = identify or self._peercred
        self._sock: socket.socket | None = None

    @staticmethod
    def _peercred(conn: socket.socket) -> ClientIdentity:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _, uid, _ = struct.unpack("3i", creds)
        return ClientIdentity(user=f"uid={uid}", is_admin=(uid == 0))

    def serve(self) -> None:
        if os.path.exists(self.path):
            os.unlink(self.path)
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.path)
        # Solo desarrollo/pruebas en Linux (en Windows se usa la tubería con DACL)
        os.chmod(self.path, 0o660)  # nosec B103 - socket de desarrollo en Linux
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            if not self._sem.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._client, args=(conn,), daemon=True,
                             name="ipc-client").start()
        self._sock.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass

    def _client(self, conn: socket.socket) -> None:
        try:
            who = self.identify(conn)

            def read_exact(n: int) -> bytes:
                buf = b""
                while len(buf) < n:
                    chunk = conn.recv(n - len(buf))
                    if not chunk:
                        raise EOFError
                    buf += chunk
                return buf

            while not self._stop.is_set():
                msg = read_message(read_exact)
                conn.sendall(_dispatch(self.handler, msg, who))
        except (EOFError, ConnectionError, ProtocolError):
            pass
        except Exception:
            log.exception("Error en cliente IPC")
        finally:
            conn.close()
            self._sem.release()


class NamedPipeServer(_Base):
    def __init__(self, handler: Handler, name: str):
        super().__init__(handler)
        self.name = name
        import win32event
        self._stop_event = win32event.CreateEvent(None, True, False, None)

    def _wake(self) -> None:
        import win32event
        win32event.SetEvent(self._stop_event)

    def _security(self):
        import pywintypes
        import win32security
        sa = pywintypes.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            PIPE_SDDL, win32security.SDDL_REVISION_1)
        return sa

    def serve(self) -> None:
        import pywintypes
        import win32event
        import win32file
        import win32pipe
        import winerror

        PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
        FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
        sa = self._security()
        first = True
        while not self._stop.is_set():
            open_mode = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
            if first:
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
            try:
                h = win32pipe.CreateNamedPipe(
                    self.name, open_mode,
                    win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE |
                    win32pipe.PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    win32pipe.PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, sa)
            except pywintypes.error as exc:
                log.critical("No se puede crear la tubería IPC (%s). ¿Otro proceso la usa?", exc)
                self._stop.wait(10)
                continue
            first = False
            ov = pywintypes.OVERLAPPED()
            ov.hEvent = win32event.CreateEvent(None, True, False, None)
            rc = win32pipe.ConnectNamedPipe(h, ov)
            if rc == winerror.ERROR_IO_PENDING:
                w = win32event.WaitForMultipleObjects([ov.hEvent, self._stop_event], False,
                                                      win32event.INFINITE)
                if w != win32event.WAIT_OBJECT_0:
                    win32file.CancelIo(h)
                    win32file.CloseHandle(h)
                    break
            elif rc not in (0, winerror.ERROR_PIPE_CONNECTED):
                win32file.CloseHandle(h)
                continue
            if not self._sem.acquire(blocking=False):
                win32pipe.DisconnectNamedPipe(h)
                win32file.CloseHandle(h)
                continue
            threading.Thread(target=self._client, args=(h,), daemon=True,
                             name="ipc-client").start()

    def _io(self, h, op: str, data_or_size):
        import pywintypes
        import win32event
        import win32file
        ov = pywintypes.OVERLAPPED()
        ov.hEvent = win32event.CreateEvent(None, True, False, None)
        if op == "read":
            buf = win32file.AllocateReadBuffer(data_or_size)
            win32file.ReadFile(h, buf, ov)
        else:
            win32file.WriteFile(h, data_or_size, ov)
        w = win32event.WaitForMultipleObjects([ov.hEvent, self._stop_event], False,
                                              win32event.INFINITE)
        if w != win32event.WAIT_OBJECT_0:
            win32file.CancelIo(h)
            raise EOFError
        n = win32file.GetOverlappedResult(h, ov, True)
        return bytes(buf[:n]) if op == "read" else n

    def _identify(self, h) -> ClientIdentity:
        import win32api
        import win32con
        import win32security
        admins = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
        win32security.ImpersonateNamedPipeClient(h)
        try:
            tok = win32security.OpenThreadToken(win32api.GetCurrentThread(),
                                                win32con.TOKEN_QUERY, True)
            sid = win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
            # Con UAC, un administrador NO elevado tiene el grupo como "solo denegar":
            # CheckTokenMembership devuelve False y no se le conceden privilegios.
            is_admin = bool(win32security.CheckTokenMembership(tok, admins))
        finally:
            win32security.RevertToSelf()
        try:
            name, domain, _ = win32security.LookupAccountSid(None, sid)
            user = f"{domain}\\{name}"
        except Exception:
            user = win32security.ConvertSidToStringSid(sid)
        return ClientIdentity(user=user, is_admin=is_admin)

    def _client(self, h) -> None:
        import pywintypes
        import win32file
        import win32pipe
        who: ClientIdentity | None = None
        try:
            def read_exact(n: int) -> bytes:
                buf = b""
                while len(buf) < n:
                    chunk = self._io(h, "read", n - len(buf))
                    if not chunk:
                        raise EOFError
                    buf += chunk
                return buf

            while not self._stop.is_set():
                msg = read_message(read_exact)
                if who is None:  # requiere haber leído datos de la tubería
                    who = self._identify(h)
                self._io(h, "write", _dispatch(self.handler, msg, who))
        except (EOFError, ProtocolError):
            pass
        except pywintypes.error as exc:
            if exc.winerror not in (109, 232, 233, 995):  # pipe cerrada / cancelada
                log.warning("Error de tubería IPC: %s", exc)
        except Exception:
            log.exception("Error en cliente IPC")
        finally:
            try:
                win32pipe.DisconnectNamedPipe(h)
            except pywintypes.error:
                pass
            win32file.CloseHandle(h)
            self._sem.release()


def create_server(handler: Handler, address: str) -> _Base:
    if os.name == "nt":
        return NamedPipeServer(handler, address)
    return UnixSocketServer(handler, address)
