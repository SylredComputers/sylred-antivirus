# Arquitectura

```
 Usuario (sin privilegios)            Servicio SylredAV (LocalSystem, privilegios recortados)
┌──────────────────────┐   tubería   ┌──────────────────────────────────────────────────────┐
│ SylredAV.exe (GUI)   │  \\.\pipe\  │ ServiceHost                                          │
│  PySide6, bandeja,   │◄──SylredAV─►│  ├─ IPC server (JSON, identidad por token)           │
│  notificaciones      │   JSON      │  ├─ AntivirusCore                                    │
└─────────┬────────────┘             │  │   ├─ ClamdSupervisor ──► clamd.exe (127.0.0.1)    │
          │ UAC (runas)              │  │   │      Job Object: muere con el servicio         │
┌─────────▼────────────┐             │  │   ├─ FreshclamRunner ──► freshclam.exe (puntual)  │
│ SylredAV.exe         │──tubería───►│  │   ├─ ScanJob (N hilos, sesiones IDSESSION)        │
│ --admin-action …     │  (token     │  │   ├─ ResidentMonitor (ReadDirectoryChangesW, USB) │
│ (proceso elevado)    │   elevado)  │  │   ├─ Quarantine (AES-256-GCM)                     │
└──────────────────────┘             │  │   └─ History (SQLite WAL)                         │
                                     │  └─ Programador de actualizaciones y avisos          │
                                     └──────────────────────────────────────────────────────┘
```

## Módulos (`src/sylredav/`)

| Ruta | Responsabilidad |
|---|---|
| `paths.py` | Rutas fijas de instalación y datos; localización de los binarios de ClamAV. |
| `settings.py` | Configuración JSON con validación de tipos y rangos; escritura atómica. |
| `validation.py` | Validación de rutas (dispositivos, UNC, ADS, nombres reservados, NUL…). |
| `clamav/confgen.py` | Genera `clamd.conf` y `freshclam.conf`: el usuario nunca toca rutas. |
| `clamav/clamd_client.py` | Protocolo clamd: `zSCAN` en sesión `IDSESSION`, `INSTREAM` como alternativa, `PING`, `VERSION`, `RELOAD`. |
| `clamav/supervisor.py` | Arranque de clamd, salud por PING, reinicio con espera progresiva, puerto libre, elimina clamd huérfanos. |
| `clamav/freshclam.py` | Ejecuta freshclam, interpreta códigos y salida, comprueba CDN y DNS `current.cvd.clamav.net`. |
| `clamav/dbinfo.py` | Lee la cabecera de `main/daily/bytecode.cvd/.cld` (versión, firmas, fecha). |
| `core/scanner.py` | Recorrido de archivos (sin seguir uniones ni enlaces, omite marcadores de OneDrive), cola acotada, hilos, cancelación y progreso. |
| `core/targets.py` | Objetivos de análisis rápido y completo, perfiles de usuario, claves Run, unidades. |
| `core/quarantine.py` | Cuarentena cifrada; borrado diferido al reinicio de archivos bloqueados. |
| `core/resident.py` | Vigilancia de carpetas, espera a que el archivo termine de escribirse, caché anti-repetición, USB. |
| `core/engine.py` | Orquestación, estado global de protección, eventos y tabla de comandos con permisos. |
| `core/history.py` | SQLite: análisis, amenazas, cuarentena y actualizaciones. |
| `ipc/` | Protocolo (longitud + JSON, sin pickle), servidor de tubería con DACL, cliente con `SECURITY_IDENTIFICATION`. |
| `service/` | Servicio de Windows (pywin32), instalación con recuperación y privilegios mínimos, modo consola. |
| `winplat/security.py` | ACL NTFS, Job Object, `MoveFileEx` diferido, enumeración de unidades. |
| `gui/` | Ventana, páginas, tema oscuro, iconos vectoriales propios, bandeja y elevación UAC. |

## Por qué un servicio propio

ClamAV 1.5 para Windows trae una opción para registrar clamd y freshclam como servicios,
pero no cubre lo que pide el proyecto: supervisión con reintentos, recarga tras actualizar,
detección de procesos duplicados, puerto alternativo si otro ClamAV ocupa el 3310, cuarentena,
protección residente, historial e IPC autenticada. Por eso `SylredAVService` es el único
servicio registrado y **clamd y freshclam son procesos hijos** controlados por él.

## Flujo de una detección

1. `ScanJob` o `ResidentMonitor` envía la ruta a clamd (`zSCAN`). Si clamd no puede abrirla, el servicio lee el archivo y lo manda por `INSTREAM`.
2. Si clamd responde `FOUND`, se registra la amenaza en SQLite y se emite un evento.
3. Análisis manual: la amenaza queda **pendiente** de que el usuario decida. Residente: va a la cuarentena (configurable a «solo avisar»).
4. La GUI recibe el evento (sondeo de 0,5 a 1 s) y muestra una notificación en la bandeja.

## Comandos IPC

Sin privilegios: `status`, `scan.*`, `update.*`, `threats.list`, `threats.quarantine`, `quarantine.list`,
`settings.get`, `events.since`, `history.*`, `drives.list`, `logs.tail`.

Solo para procesos **elevados**: `threats.delete`, `threats.ignore`, `quarantine.restore`,
`quarantine.delete`, `settings.set`, `engine.restart`.
