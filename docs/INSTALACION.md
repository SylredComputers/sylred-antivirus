# Instalación y funcionamiento

## Requisitos del equipo

- Windows 10 1809 o posterior, o Windows 11, de 64 bits.
- **2 GB de RAM libres para el motor.** clamd carga unos 10 millones de firmas (alrededor de 1,2 GB) y, durante la recarga tras una actualización, puede necesitar el doble por un momento (`ConcurrentDatabaseReload`).
- 1,5 GB de disco: programa (unos 450 MB con ClamAV) y firmas (unos 400 MB).
- Conexión a Internet para descargar firmas (`database.clamav.net`, HTTPS 443).

## Qué hace el instalador

1. Copia el programa en `C:\Program Files\Sylred Antivirus\` (con `clamav\` dentro).
2. `SylredAVService.exe --init`: crea `C:\ProgramData\SylredAV\{db,quarantine,conf,logs,state,tmp}`, aplica permisos (solo SYSTEM y Administradores) y genera `clamd.conf` y `freshclam.conf`.
3. `--install`: registra el servicio **SylredAV** con inicio automático, recuperación (reinicia a los 5 s, 30 s y 2 min) y privilegios mínimos.
4. `--start`: inicia el servicio. Sin firmas instaladas, el servicio lanza FreshClam al momento. La primera descarga tarda entre 1 y 5 minutos según la conexión, y el motor tarda entre 20 y 60 s en cargar las firmas.
5. Crea los accesos directos (menú Inicio y, opcionalmente, escritorio) y el icono de bandeja al iniciar sesión (`HKLM\...\Run`).

Actualizar a una versión nueva: ejecutar el nuevo instalador encima. Detiene el servicio,
reemplaza los archivos y lo vuelve a iniciar, conservando cuarentena, historial y firmas.

Desinstalar: Configuración > Aplicaciones. Detiene y elimina el servicio y pregunta si
borrar también los datos de `ProgramData`.

## Gestión del servicio

```powershell
# PowerShell COMO ADMINISTRADOR
Get-Service SylredAV
& "C:\Program Files\Sylred Antivirus\SylredAVService.exe" --status    # running/stopped
& "C:\Program Files\Sylred Antivirus\SylredAVService.exe" --restart
Restart-Service SylredAV
```

También desde la aplicación: **Ajustes > Servicio de protección** (pide UAC).

## Archivos y registros

| Ruta | Contenido |
|---|---|
| `C:\ProgramData\SylredAV\logs\service.log` | Servicio (rotación 5 × 5 MB). |
| `C:\ProgramData\SylredAV\logs\clamd.log` / `freshclam.log` | Motor y actualizaciones. |
| `C:\ProgramData\SylredAV\conf\settings.json` | Configuración (editable desde Ajustes). |
| `C:\ProgramData\SylredAV\state\history.sqlite3` | Historial. |
| `%LOCALAPPDATA%\SylredAV\logs\gui.log` | Interfaz de cada usuario. |
| Visor de eventos > Aplicación (origen SylredAV) | Arranque, parada y fallos fatales del servicio. |

Todos los registros del servicio se ven también en la página **Registros** de la aplicación.

## Problemas frecuentes

| Síntoma | Causa y solución |
|---|---|
| «Faltan las firmas oficiales» | No hay conexión con `database.clamav.net`. Pulse *Comprobar servidores*. Si hay proxy, configúrelo en Ajustes. |
| Error 403 o 429 al actualizar | El CDN de ClamAV bloquea o limita esa IP. FreshClam respeta un periodo de espera («cool-down»); se reintenta solo a los 30 min. |
| El motor se queda en «Cargando firmas» | Poca RAM. Cierre programas o amplíe la memoria; el supervisor reinicia clamd si no responde en 10 min. |
| Puerto 3310 ocupado | Ya hay otro ClamAV instalado. El servicio elige automáticamente un puerto libre (3311–3329). |
| No aparecen notificaciones | Active las notificaciones de Windows para Sylred Antivirus y compruebe *Ajustes > Mostrar notificaciones*. |
