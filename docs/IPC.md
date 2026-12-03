# Integración con Sylred Antivirus (API local por tubería con nombre)

Cualquier programa local (por ejemplo **WinTaller**) puede consultar y controlar Sylred
Antivirus a través de la misma tubería que usa su interfaz gráfica. No hace falta
ningún componente adicional.

## Detección de la instalación

| Qué | Dónde |
|---|---|
| Servicio | Nombre `SylredAV` (`Get-Service SylredAV`), inicio automático |
| Carpeta de instalación | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{8F3C2A51-6B7E-4D1A-9C55-5A1E2B7D9F10}_is1`, valor `InstallLocation` (por defecto `C:\Program Files\Sylred Antivirus\`) |
| Interfaz | `<InstallLocation>\SylredAV.exe` (`--tray` = iniciar minimizado; si ya está abierta, la muestra) |
| Versión | Valor `DisplayVersion` de la misma clave, o `status.version` por la API |
| Última versión publicada | `https://api.github.com/repos/SylredComputers/sylred-antivirus/releases/latest` (activos `SylredAntivirus-<v>-x64-setup.exe` y `SHA256SUMS.txt`) |

## Transporte

- Tubería: `\\.\pipe\SylredAV` (solo local; las conexiones remotas se rechazan).
- Abrir en modo lectura/escritura con nivel de suplantación **Identification** (C#:
  `new NamedPipeClientStream(".", "SylredAV", PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Identification)`;
  Win32: `CreateFile` con `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`).
- Si la tubería no existe, el servicio está detenido o no instalado.
- Mensajes: **4 bytes big-endian con la longitud** + **JSON UTF-8**. Máximo 16 MB.
- Petición: `{"cmd": "<comando>", "args": {...}}`. Se pueden enviar varias por conexión.
- Respuesta: `{"ok": true, "data": ...}` o `{"ok": false, "code": "error|access_denied|internal", "error": "<mensaje en español>"}`.

## Comandos disponibles para usuarios sin privilegios

| Comando | Argumentos | Devuelve |
|---|---|---|
| `ping` | — | `"pong"` |
| `status` | — | Estado completo (ver abajo) |
| `scan.start` | `kind`: `quick` \| `full` \| `custom` \| `drive`; `paths`: lista de rutas absolutas (solo `custom`/`drive`, 1–100) | Estado del análisis. Error si ya hay uno en curso o el motor no está listo |
| `scan.status` | — | `null` o `{state: running\|completed\|cancelled\|failed, progress: 0..1\|null, files, threats, errors, skipped, elapsed, current, message, hits:[{threat_id,path,signature,time}]}` |
| `scan.cancel` | — | `true` si había análisis en curso |
| `update.run` | — | `true` si se inició la actualización de firmas |
| `update.status` | — | `{running, last}` |
| `update.check_servers` | — | Conectividad con el CDN de ClamAV |
| `update.check_versions` | — | `{engine_installed, engine_latest, engine_outdated, app_current, app_latest, app_url, app_outdated, checked}` |
| `threats.list` | `active_only`: bool | Lista de amenazas `{id, path, signature, detected, source, status}` |
| `threats.quarantine` | `id`: entero | Aísla la amenaza en la cuarentena cifrada |
| `quarantine.list` | — | Elementos en cuarentena |
| `events.since` | `id`: entero (0 = todos) | Eventos `{id, time, level: info\|success\|warning\|error\|danger, kind, message, data}` |
| `history.scans` / `history.updates` | — | Historial |
| `drives.list` | — | Unidades `{root, type, label, ready, total, free, system}` |
| `settings.get` | — | Configuración actual |
| `logs.tail` | `name`: `service`\|`clamd`\|`freshclam`; `lines` | Últimas líneas del registro |

**Solo procesos elevados (UAC):** `threats.delete`, `threats.ignore`, `quarantine.restore`,
`quarantine.delete`, `settings.set`, `engine.restart`. Desde un proceso normal responden
`access_denied`. Lo recomendado es abrir la interfaz de Sylred para estas acciones.

## Campos principales de `status`

```json
{
  "version": "1.0.1",
  "protection": {"level": "protected|warning|danger", "issues": ["texto..."]},
  "engine": {"state": "running|loading|no_database|error|stopped", "version": "ClamAV 1.5.5/27830/...", "restarts": 0},
  "databases": {"daily": {"version": 27830, "signatures": 2071234, "built": "2026-12-03T06:00:00+00:00"}, "main": {...}},
  "signatures_age_hours": 5.2,
  "last_update": {"finished": 1764744000.0, "message": "..."},
  "update_running": false,
  "threats": {"total": 3, "active": 1, "quarantined": 2},
  "last_scan": {"kind": "quick", "status": "completed", "files": 1234, "threats": 0, "finished": 1764744000.0},
  "scan": null,
  "resident": {"running": true, "files_scanned": 120, "threats": 0, "watched": ["..."]},
  "quarantine_count": 2,
  "versions": {"app_outdated": false, "engine_outdated": false}
}
```

Las fechas `*_finished`, `detected`, `time` son segundos epoch (UTC).
