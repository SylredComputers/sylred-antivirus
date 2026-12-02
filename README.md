# Sylred Antivirus

Antivirus gratuito para Windows 10/11 (64 bits) de **Sylred Computers**, basado en el
motor **ClamAV®** y en **FreshClam** para las firmas de virus.

| Componente | Qué hace |
|---|---|
| `SylredAVService.exe` | Servicio de Windows (LocalSystem con privilegios recortados). Arranca y supervisa `clamd`, programa FreshClam, ejecuta análisis, gestiona la cuarentena y la protección residente. |
| `SylredAV.exe` | Interfaz gráfica (PySide6), **sin privilegios**. Habla con el servicio por una tubería con nombre. Se puede abrir y cerrar sin afectar a la protección. |
| `clamav\` | Binarios oficiales de ClamAV (versión fijada en `packaging/clamav.json`, hoy 1.5.5), verificados por SHA-256. |
| `C:\ProgramData\SylredAV\` | Firmas, cuarentena cifrada, configuración, historial y registros. Solo SYSTEM y Administradores. |

## Funciones

- Análisis **rápido** (procesos en ejecución, claves Run, carpetas de inicio, descargas, escritorio, temporales), **completo** (unidades fijas), **personalizado** y de **unidades USB / discos externos**.
- Progreso en tiempo real (archivos, amenazas, tiempo, archivo actual) y botón **Detener**.
- **FreshClam**: actualización manual y automática (cada 4 h por defecto), comprobación de servidores (CDN + registro DNS de versiones), versión y fecha de cada base, proxy opcional y mensajes de error comprensibles.
- **Amenazas**: listado con firma, ruta, fecha y origen. Cuarentena, eliminación e «ignorar». **Nunca se borra nada sin confirmación**.
- **Cuarentena cifrada** AES-256-GCM con verificación de integridad y SHA-256. Restaurar o eliminar exige **autorización de administrador (UAC)**.
- **Protección residente**: vigilancia de carpetas de riesgo y unidades USB, con análisis inmediato de archivos nuevos o modificados. Ver los límites reales en [docs/PROTECCION_RESIDENTE.md](docs/PROTECCION_RESIDENTE.md).
- Notificaciones de escritorio, historial de análisis, actualizaciones y amenazas, y registros consultables desde la propia aplicación.
- Aviso en el panel cuando hay una versión nueva del programa (GitHub Releases) o del motor ClamAV. Nunca se instala nada sin intervención del usuario.
- **Windows Defender no se desactiva ni se modifica.**

## Compilar el instalador (en Windows)

Requisitos: Python 3.12 (`winget install Python.Python.3.12`) e Inno Setup 6 (`winget install JRSoftware.InnoSetup`).

```powershell
# PowerShell normal (sin administrador), en la carpeta del proyecto
powershell -ExecutionPolicy Bypass -File .\build.ps1
# Con firmas incluidas en el instalador (~250 MB más, protección inmediata sin Internet):
powershell -ExecutionPolicy Bypass -File .\build.ps1 -BundleSignatures
```

Resultado: `dist\installer\SylredAntivirus-<versión>-x64-setup.exe`.

Las dependencias se instalan **fijadas y verificadas por hash** (`requirements-dev.lock`). Si el archivo cambia, `build.ps1` recrea el entorno virtual automáticamente.

Con **TinyWall** u otro cortafuegos de lista blanca, permita la salida de `python.exe` y `powershell.exe` mientras compila, o use temporalmente el modo de aprendizaje.

## Publicar una versión

1. Cambie `__version__` en `src/sylredav/__init__.py` (y `UPDATE_REPO` la primera vez).
2. `git tag v1.0.1 && git push --tags`
3. GitHub Actions compila y prueba en Windows y publica la *Release* con el instalador y `SHA256SUMS.txt`.

## Actualizar ClamAV

Cuando Cisco Talos publique un parche, cambie `version` y `sha256` en `packaging/clamav.json` y publique una versión nueva.

## Desarrollo

```powershell
py -3.12 -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt -r requirements-dev.txt
.\scripts\fetch_clamav.ps1                       # ClamAV oficial en .\clamav
# PowerShell COMO ADMINISTRADOR: servicio en primer plano
.\.venv\Scripts\python run_service.py --console
# Otra PowerShell (normal): interfaz
.\.venv\Scripts\python run_gui.py
```

## Documentación

- [Arquitectura](docs/ARQUITECTURA.md)
- [Instalación y funcionamiento](docs/INSTALACION.md)
- [Protección residente: alcance y límites](docs/PROTECCION_RESIDENTE.md)
- [Seguridad](docs/SEGURIDAD.md)
- [Pruebas realizadas y pendientes](docs/PRUEBAS.md)
- [Auditoría de seguridad (ISO 27002)](docs/AUDITORIA_SEGURIDAD.md)
- [Política de seguridad y reporte de vulnerabilidades](SECURITY.md)

## Licencias

El código de Sylred Antivirus se distribuye bajo **licencia MIT** (`LICENSE`): puede usarse, modificarse y redistribuirse libremente, siempre que se conserve el aviso de copyright y el texto de la licencia.

ClamAV® es una marca de Cisco Systems, Inc. y se distribuye bajo GPLv2: ver
`THIRD_PARTY_NOTICES.txt`. Sylred Antivirus usa ClamAV como **programa independiente**
(comunicación por socket con `clamd` y ejecución de `freshclam`), sin enlazar `libclamav`.
