"""Permisos NTFS, objetos Job y utilidades de proceso en Windows."""
from __future__ import annotations

import logging
import os
from pathlib import Path

from . import IS_WINDOWS

log = logging.getLogger(__name__)


def harden_directory(path: Path, users_read: bool = False) -> None:
    """Deja una carpeta (y lo que herede) accesible solo para SYSTEM y Administradores.

    Se desactiva la herencia del padre (DACL protegida) para que ProgramData no
    conceda permisos de creación a usuarios estándar.
    """
    path.mkdir(parents=True, exist_ok=True)
    if not IS_WINDOWS:
        os.chmod(path, 0o755 if users_read else 0o700)
        return
    import ntsecuritycon as con
    import win32security as ws

    inherit = ws.OBJECT_INHERIT_ACE | ws.CONTAINER_INHERIT_ACE
    dacl = ws.ACL()
    for sid_type in (ws.WinLocalSystemSid, ws.WinBuiltinAdministratorsSid):
        dacl.AddAccessAllowedAceEx(ws.ACL_REVISION, inherit, con.FILE_ALL_ACCESS,
                                   ws.CreateWellKnownSid(sid_type))
    if users_read:
        dacl.AddAccessAllowedAceEx(ws.ACL_REVISION, inherit,
                                   con.FILE_GENERIC_READ | con.FILE_GENERIC_EXECUTE,
                                   ws.CreateWellKnownSid(ws.WinBuiltinUsersSid))
    ws.SetNamedSecurityInfo(
        str(path), ws.SE_FILE_OBJECT,
        ws.DACL_SECURITY_INFORMATION | ws.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, dacl, None)


def harden_file(path: Path) -> None:
    if not IS_WINDOWS:
        os.chmod(path, 0o600)
        return
    import ntsecuritycon as con
    import win32security as ws

    dacl = ws.ACL()
    for sid_type in (ws.WinLocalSystemSid, ws.WinBuiltinAdministratorsSid):
        dacl.AddAccessAllowedAce(ws.ACL_REVISION, con.FILE_ALL_ACCESS,
                                 ws.CreateWellKnownSid(sid_type))
    ws.SetNamedSecurityInfo(
        str(path), ws.SE_FILE_OBJECT,
        ws.DACL_SECURITY_INFORMATION | ws.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, dacl, None)


class KillOnCloseJob:
    """Objeto Job de Windows: si el servicio muere, clamd muere con él (sin huérfanos)."""

    def __init__(self) -> None:
        self.handle = None
        if not IS_WINDOWS:
            return
        import win32job
        self.handle = win32job.CreateJobObject(None, "")
        info = win32job.QueryInformationJobObject(
            self.handle, win32job.JobObjectExtendedLimitInformation)
        info["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(
            self.handle, win32job.JobObjectExtendedLimitInformation, info)

    def assign(self, pid: int) -> None:
        if not self.handle:
            return
        import win32api
        import win32con
        import win32job
        h = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE,
                                 False, pid)
        try:
            win32job.AssignProcessToJobObject(self.handle, h)
        finally:
            win32api.CloseHandle(h)


def delete_on_reboot(path: Path) -> bool:
    """Programa el borrado de un archivo bloqueado para el próximo reinicio."""
    if not IS_WINDOWS:
        return False
    try:
        import win32file
        win32file.MoveFileEx(str(path), None, win32file.MOVEFILE_DELAY_UNTIL_REBOOT)
        return True
    except Exception as exc:  # pywintypes.error
        log.error("No se pudo programar el borrado de %s: %s", path, exc)
        return False


def list_drives() -> list[dict]:
    """Unidades disponibles con su tipo (fixed, removable, cdrom, network)."""
    drives: list[dict] = []
    if IS_WINDOWS:
        import win32api
        import win32file
        types = {win32file.DRIVE_FIXED: "fixed", win32file.DRIVE_REMOVABLE: "removable",
                 win32file.DRIVE_CDROM: "cdrom", win32file.DRIVE_REMOTE: "network",
                 win32file.DRIVE_RAMDISK: "ramdisk"}
        system_drive = os.environ.get("SystemDrive", "C:").upper() + "\\"
        for root in win32api.GetLogicalDriveStrings().split("\x00"):
            if not root:
                continue
            kind = types.get(win32file.GetDriveType(root), "unknown")
            label, ready = "", True
            try:
                label = win32api.GetVolumeInformation(root)[0]
            except Exception:
                ready = False  # lector de tarjetas vacío, CD sin disco...
            total = free = 0
            if ready:
                try:
                    _, total, free = win32file.GetDiskFreeSpaceEx(root)
                except Exception:
                    pass
            drives.append({"root": root, "type": kind, "label": label, "ready": ready,
                           "total": total, "free": free,
                           "system": root.upper() == system_drive})
        return drives
    import psutil
    for p in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(p.mountpoint)
            total, free = u.total, u.free
        except OSError:
            total = free = 0
        drives.append({"root": p.mountpoint, "type": "removable" if "removable" in p.opts
                       else "fixed", "label": p.device, "ready": True, "total": total,
                       "free": free, "system": p.mountpoint == "/"})
    return drives
