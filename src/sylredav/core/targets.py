"""Definición de objetivos para los análisis rápido, completo y de unidades."""
from __future__ import annotations

import logging
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

import psutil

from ..winplat import IS_WINDOWS
from ..winplat.security import list_drives

log = logging.getLogger(__name__)

# Extensiones de riesgo para el análisis rápido en carpetas de usuario grandes
RISKY_EXT = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv", ".efi",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
    ".lnk", ".url", ".msi", ".msp", ".msix", ".appx", ".jar", ".reg", ".chm", ".inf",
    ".doc", ".docm", ".dot", ".dotm", ".xls", ".xlsm", ".xlsb", ".xlam", ".ppt", ".pptm",
    ".rtf", ".pdf", ".one", ".iso", ".img", ".vhd", ".vhdx",
    ".zip", ".rar", ".7z", ".cab", ".gz", ".tar", ".xz", ".bz2", ".arj", ".ace",
    ".html", ".htm", ".svg", ".py", ".elf", ".so", ".apk",
}

# Archivos del sistema siempre bloqueados o sin interés (raíz de la unidad)
SKIP_ROOT_FILES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp"}
# Carpetas que se omiten en el análisis completo
SKIP_DIR_NAMES = {"system volume information"}
# WinSxS son enlaces duros de System32: analizarlo duplica el trabajo
SKIP_DIR_SUFFIXES = (os.path.normcase(os.path.join("Windows", "WinSxS")),)


@dataclass(frozen=True)
class ScanTarget:
    path: str
    recursive: bool = True
    risky_only: bool = False


def user_profiles() -> list[Path]:
    if not IS_WINDOWS:
        return [Path.home()]
    import winreg
    profiles: list[Path] = []
    key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(key, i)
                except OSError:
                    break
                i += 1
                if not sid.startswith("S-1-5-21-"):
                    continue  # solo cuentas de usuario reales
                try:
                    with winreg.OpenKey(key, sid) as sub:
                        raw, _ = winreg.QueryValueEx(sub, "ProfileImagePath")
                        p = Path(os.path.expandvars(raw))
                        if p.is_dir():
                            profiles.append(p)
                except OSError:
                    continue
    except OSError as exc:
        log.warning("No se pudo leer ProfileList: %s", exc)
    return profiles


def _exe_from_command(cmd: str) -> str | None:
    cmd = os.path.expandvars(cmd.strip())
    if not cmd:
        return None
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 1 else None
    m = re.match(r"(.+?\.(exe|com|bat|cmd|scr|dll))\b", cmd, re.I)
    if m:
        return m.group(1)
    try:
        return shlex.split(cmd, posix=False)[0]
    except ValueError:
        return None


def autorun_files() -> list[str]:
    """Ejecutables registrados en claves Run/RunOnce (HKLM y de cada usuario cargado)."""
    if not IS_WINDOWS:
        return []
    import winreg
    found: list[str] = []
    subkeys = [r"Software\Microsoft\Windows\CurrentVersion\Run",
               r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
               r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"]
    hives = [(winreg.HKEY_LOCAL_MACHINE, "")]
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, "") as users:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(users, i)
                except OSError:
                    break
                i += 1
                if sid.startswith("S-1-5-21-") and not sid.endswith("_Classes"):
                    hives.append((winreg.HKEY_USERS, sid + "\\"))
    except OSError:
        pass
    for hive, prefix in hives:
        for sk in subkeys:
            try:
                with winreg.OpenKey(hive, prefix + sk) as key:
                    j = 0
                    while True:
                        try:
                            _, value, typ = winreg.EnumValue(key, j)
                        except OSError:
                            break
                        j += 1
                        if typ in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and isinstance(value, str):
                            exe = _exe_from_command(value)
                            if exe and os.path.isfile(exe):
                                found.append(exe)
            except OSError:
                continue
    return found


def running_executables() -> list[str]:
    exes: set[str] = set()
    for p in psutil.process_iter(["exe"]):
        try:
            exe = p.info.get("exe")
            if exe and os.path.isfile(exe):
                exes.add(exe)
        except (psutil.Error, OSError):
            continue
    return sorted(exes)


def quick_scan_targets() -> list[ScanTarget]:
    t: list[ScanTarget] = []
    for exe in running_executables() + autorun_files():
        t.append(ScanTarget(exe, recursive=False))
    if IS_WINDOWS:
        windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        progdata = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        t.append(ScanTarget(str(windir / "Temp")))
        t.append(ScanTarget(str(progdata / r"Microsoft\Windows\Start Menu\Programs\Startup")))
        for prof in user_profiles():
            t += [
                ScanTarget(str(prof / "Downloads"), risky_only=True),
                ScanTarget(str(prof / "Desktop"), risky_only=True),
                ScanTarget(str(prof / r"AppData\Local\Temp")),
                ScanTarget(str(prof / r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")),
            ]
    else:
        home = Path.home()
        t += [ScanTarget(str(home / "Downloads"), risky_only=True),
              ScanTarget(str(home / "Desktop"), risky_only=True), ScanTarget("/tmp")]  # nosec B108 - solo Linux (desarrollo)
    seen: set[str] = set()
    out = []
    for x in t:
        key = os.path.normcase(x.path)
        if key not in seen and os.path.exists(x.path):
            seen.add(key)
            out.append(x)
    return out


def full_scan_targets(include_removable: bool = False) -> tuple[list[ScanTarget], int]:
    """Unidades fijas (y opcionalmente extraíbles). Devuelve también los bytes usados
    para estimar el progreso."""
    targets, used = [], 0
    for d in list_drives():
        if not d["ready"] or d["type"] not in ("fixed", "removable"):
            continue
        if d["type"] == "removable" and not include_removable:
            continue
        targets.append(ScanTarget(d["root"]))
        used += max(0, d["total"] - d["free"])
    return targets, used


def removable_drives() -> list[dict]:
    """Unidades externas candidatas: extraíbles y discos fijos que no son del sistema
    (los discos USB grandes suelen presentarse como 'fixed')."""
    return [d for d in list_drives() if d["ready"] and not d["system"]
            and d["type"] in ("removable", "fixed")]
