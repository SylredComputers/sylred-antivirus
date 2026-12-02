"""Genera clamd.conf y freshclam.conf. El usuario nunca configura rutas a mano."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from ..paths import AppPaths, ClamAVBinaries
from ..settings import Settings

HEADER = "# Generado automáticamente por Sylred Antivirus. Los cambios manuales se sobrescriben.\n"


def _q(p: Path | str) -> str:
    s = str(p)
    if '"' in s or "\n" in s:
        raise ValueError(f"Ruta no válida para configuración: {s!r}")
    return f'"{s}"'


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


def clamd_conf_text(paths: AppPaths, bins: ClamAVBinaries, s: Settings,
                    port: int, extra: dict[str, str] | None = None) -> str:
    max_mb = s.max_file_size_mb
    threads = max(2, min(16, (os.cpu_count() or 2)))
    lines = [
        HEADER,
        f"DatabaseDirectory {_q(paths.db_dir)}",
        f"LogFile {_q(paths.logs_dir / 'clamd.log')}",
        # Extracción de archivos comprimidos en carpeta protegida (y fuera de las
        # carpetas vigiladas por la protección residente, p. ej. C:\\Windows\\Temp)
        f"TemporaryDirectory {_q(paths.tmp_dir)}",
        "LogFileMaxSize 5M",
        "LogRotate yes",
        "LogTime yes",
        "LogClean no",
        "ExtendedDetectionInfo yes",
        # Solo escucha en loopback: ningún equipo de la red puede usar el motor.
        f"TCPSocket {port}",
        "TCPAddr 127.0.0.1",
        "Foreground yes",
        f"MaxThreads {threads}",
        "MaxQueue 200",
        "ReadTimeout 180",
        "CommandReadTimeout 30",
        "IdleTimeout 60",
        "SelfCheck 3600",
        "ConcurrentDatabaseReload yes",
        "FollowDirectorySymlinks no",
        "FollowFileSymlinks no",
        f"StreamMaxLength {max_mb}M",
        f"MaxFileSize {max_mb}M",
        f"MaxScanSize {min(4000, max_mb * 2)}M",
        f"ScanArchive {'yes' if s.scan_archives else 'no'}",
        "ScanPE yes",
        "ScanOLE2 yes",
        "ScanPDF yes",
        "ScanHTML yes",
        "ScanMail yes",
        "AlertBrokenExecutables no",
        "AlertEncrypted no",
        "Bytecode yes",
        "ExitOnOOM yes",
    ]
    if bins.certs_dir:
        lines.insert(2, f"CVDCertsDirectory {_q(bins.certs_dir)}")
    for k, v in (extra or {}).items():
        lines.append(f"{k} {v}")
    return "\n".join(lines) + "\n"


def freshclam_conf_text(paths: AppPaths, bins: ClamAVBinaries, s: Settings,
                        extra: dict[str, str] | None = None,
                        custom_urls: list[str] | None = None,
                        official: bool = True) -> str:
    lines = [
        HEADER,
        f"DatabaseDirectory {_q(paths.db_dir)}",
        f"UpdateLogFile {_q(paths.logs_dir / 'freshclam.log')}",
        "LogFileMaxSize 5M",
        "LogRotate yes",
        "LogTime yes",
        "ConnectTimeout 30",
        "ReceiveTimeout 600",
        "ScriptedUpdates yes",
        "Bytecode yes",
        "TestDatabases yes",
        f"NotifyClamd {_q(paths.clamd_conf)}",
    ]
    lines.append("DatabaseMirror database.clamav.net")
    if not official:
        # Solo pruebas: descarga únicamente las bases DatabaseCustomURL
        lines += ["ExcludeDatabase main", "ExcludeDatabase daily", "ExcludeDatabase bytecode"]
    if s.proxy_host and s.proxy_port:
        lines += [f"HTTPProxyServer {s.proxy_host}", f"HTTPProxyPort {s.proxy_port}"]
    if bins.certs_dir:
        lines.insert(2, f"CVDCertsDirectory {_q(bins.certs_dir)}")
    for url in custom_urls or []:
        lines.append(f"DatabaseCustomURL {url}")
    for k, v in (extra or {}).items():
        lines.append(f"{k} {v}")
    return "\n".join(lines) + "\n"


def write_configs(paths: AppPaths, bins: ClamAVBinaries, s: Settings, port: int,
                  clamd_extra: dict[str, str] | None = None,
                  freshclam_extra: dict[str, str] | None = None,
                  custom_urls: list[str] | None = None,
                  official: bool = True) -> None:
    _atomic_write(paths.clamd_conf, clamd_conf_text(paths, bins, s, port, clamd_extra))
    _atomic_write(paths.freshclam_conf,
                  freshclam_conf_text(paths, bins, s, freshclam_extra, custom_urls, official))
