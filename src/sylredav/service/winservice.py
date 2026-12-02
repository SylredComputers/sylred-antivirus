"""Servicio de Windows (pywin32) y utilidades de instalación del servicio.

Por qué LocalSystem: para analizar y aislar archivos de cualquier perfil de
usuario, programar el borrado de archivos bloqueados y proteger la cuarentena.
Para reducir superficie se limita el token a los privilegios estrictamente
necesarios (SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO): el resto se elimina.
"""
from __future__ import annotations

import logging
import sys
import threading
import time

import servicemanager
import win32event
import win32service
import win32serviceutil

from .. import SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME

log = logging.getLogger(__name__)

REQUIRED_PRIVILEGES = [
    "SeChangeNotifyPrivilege",   # recorrer carpetas
    "SeBackupPrivilege",         # ReadDirectoryChangesW / lectura de carpetas protegidas
    "SeRestorePrivilege",        # restaurar archivos en su ubicación original
    "SeImpersonatePrivilege",    # identificar al cliente de la tubería IPC
    "SeDebugPrivilege",          # leer la ruta de procesos protegidos (análisis rápido)
]


class SylredService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    def __init__(self, args):
        super().__init__(args)
        self._stop_handle = win32event.CreateEvent(None, True, False, None)
        self._stop = threading.Event()

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=90_000)
        self._stop.set()
        win32event.SetEvent(self._stop_handle)

    SvcShutdown = SvcStop

    def SvcDoRun(self):
        from .host import ServiceHost
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                              servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
        try:
            host = ServiceHost()
            host.run_until(self._stop)
        except Exception as exc:
            logging.getLogger(__name__).exception("Fallo fatal del servicio")
            servicemanager.LogErrorMsg(f"Sylred Antivirus: fallo fatal: {exc}")
            # Salir con error para que el SCM aplique las acciones de recuperación
            self.ReportServiceStatus(win32service.SERVICE_STOPPED, win32ExitCode=1066,
                                     svcExitCode=1)
            sys.exit(1)
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                              servicemanager.PYS_SERVICE_STOPPED, (self._svc_name_, ""))


def run_dispatcher() -> None:
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(SylredService)
    servicemanager.StartServiceCtrlDispatcher()


def install(exe_path: str) -> None:
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
    try:
        try:
            hs = win32service.OpenService(scm, SERVICE_NAME, win32service.SERVICE_ALL_ACCESS)
            win32service.ChangeServiceConfig(
                hs, win32service.SERVICE_WIN32_OWN_PROCESS, win32service.SERVICE_AUTO_START,
                win32service.SERVICE_ERROR_NORMAL, f'"{exe_path}"', None, 0, None, None,
                None, SERVICE_DISPLAY_NAME)
        except win32service.error:
            hs = win32service.CreateService(
                scm, SERVICE_NAME, SERVICE_DISPLAY_NAME, win32service.SERVICE_ALL_ACCESS,
                win32service.SERVICE_WIN32_OWN_PROCESS, win32service.SERVICE_AUTO_START,
                win32service.SERVICE_ERROR_NORMAL, f'"{exe_path}"', None, 0, None, None, None)
        try:
            win32service.ChangeServiceConfig2(hs, win32service.SERVICE_CONFIG_DESCRIPTION,
                                              SERVICE_DESCRIPTION)
            # Recuperación: reiniciar a los 5 s, 30 s y 2 min; contador a cero cada día
            win32service.ChangeServiceConfig2(
                hs, win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
                {"ResetPeriod": 86400, "RebootMsg": None, "Command": None,
                 "Actions": [(win32service.SC_ACTION_RESTART, 5_000),
                             (win32service.SC_ACTION_RESTART, 30_000),
                             (win32service.SC_ACTION_RESTART, 120_000)]})
            win32service.ChangeServiceConfig2(
                hs, win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, True)
            try:
                win32service.ChangeServiceConfig2(
                    hs, win32service.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
                    REQUIRED_PRIVILEGES)
            except Exception as exc:  # no crítico
                print(f"Aviso: no se pudieron limitar los privilegios: {exc}")
        finally:
            win32service.CloseServiceHandle(hs)
    finally:
        win32service.CloseServiceHandle(scm)


def remove() -> None:
    stop()
    win32serviceutil.RemoveService(SERVICE_NAME)


def start() -> None:
    if query() in ("running", "starting"):
        return  # ya en marcha: no es un error
    win32serviceutil.StartService(SERVICE_NAME)


def stop(timeout: int = 90) -> None:
    try:
        status = win32serviceutil.QueryServiceStatus(SERVICE_NAME)[1]
    except Exception:
        return
    if status == win32service.SERVICE_STOPPED:
        return
    try:
        win32serviceutil.StopService(SERVICE_NAME)
    except Exception:
        pass
    deadline = time.time() + timeout
    while time.time() < deadline:
        if win32serviceutil.QueryServiceStatus(SERVICE_NAME)[1] == win32service.SERVICE_STOPPED:
            return
        time.sleep(1)


def query() -> str:
    names = {win32service.SERVICE_STOPPED: "stopped", win32service.SERVICE_RUNNING: "running",
             win32service.SERVICE_START_PENDING: "starting",
             win32service.SERVICE_STOP_PENDING: "stopping"}
    try:
        return names.get(win32serviceutil.QueryServiceStatus(SERVICE_NAME)[1], "unknown")
    except Exception:
        return "not_installed"
