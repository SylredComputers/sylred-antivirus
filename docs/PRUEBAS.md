# Pruebas

## Pruebas ejecutadas (17/11/2026) con ClamAV 1.5.4 real

Entorno: Linux x64, Python 3.13, clamd y freshclam 1.5.4 reales. El código de Windows
(tubería, servicio, ACL, UAC) no se ejecuta en este entorno: ver la sección siguiente.

| Prueba | Resultado |
|---|---|
| `tests/test_unit.py`: respuestas de clamd, validación de rutas peligrosas, configuración (rangos, tipos, JSON corrupto), cabeceras CVD/CLD, protocolo IPC y límites | ✅ 5/5 |
| `tests/test_quarantine.py`: cifrado (el contenido no aparece en claro), restauración byte a byte de 3 MB, no sobrescribir, **detección de manipulación**, borrado, rechazo de enlaces y rutas relativas | ✅ 4/4 |
| `tests/test_integration.py`: servicio + clamd + IPC reales: análisis personalizado de 53 archivos con **EICAR** en `.exe`, **dentro de un ZIP** y con nombre Unicode con espacios → 3 detecciones; segundo análisis simultáneo rechazado; cuarentena por usuario estándar; **restaurar y configurar denegado sin privilegios**; restaurar y eliminar como administrador; **detener análisis** (4000 archivos); peticiones maliciosas rechazadas (rutas relativas, inexistentes, tipos erróneos, `../../etc/passwd`); **clamd matado con SIGKILL → reinicio automático**; **protección residente**: EICAR creado en carpeta vigilada → en cuarentena en segundos, archivo limpio intacto | ✅ 6/6 |
| `tests/test_freshclam.py`: freshclam real descarga una base por HTTP (`DatabaseCustomURL`); sin acceso al CDN muestra «No se pudo conectar con los servidores de actualización…»; actualizaciones simultáneas bloqueadas | ✅ 3/3 |
| `scripts/gui_smoke.py`: GUI conectada al servicio real, capturas de las 9 páginas y de un análisis en curso | ✅ |
| PyInstaller con `packaging/sylredav.spec` (compilación Linux de comprobación): los dos ejecutables se generan, `SylredAVService --init` crea datos y configuración y `SylredAV --tray` arranca | ✅ |

> **Aviso:** el CDN `database.clamav.net` no era accesible desde el entorno de pruebas
> (proxy). Por eso la descarga de las firmas **oficiales** no está verificada aquí, aunque sí
> el mecanismo con freshclam real y el tratamiento del error. Las detecciones usan firmas
> EICAR propias (`Sylred.Test.EICAR`), equivalentes a `Win.Test.EICAR_HDB-1` de las oficiales.

## Pruebas en Windows 11 real (02/12/2026, versión 1.0.0)

| Prueba | Resultado |
|---|---|
| Compilación con `build.ps1` e instalador de Inno Setup | ✅ (con TinyWall en modo aprendizaje) |
| Servicio instalado, en ejecución e inicio automático (`Get-Service`) | ✅ |
| Conexión de la interfaz con el servicio | ❌ → **corregido**: `ImpersonateNamedPipeClient` está en `win32security`, no en `win32pipe` |
| Análisis rápido tras la corrección | ✅ en ejecución |

Cambios de la 1.0.1: ClamAV 1.5.5, aviso de versiones, dependencias con hash, PySide6-Essentials
y CI en Windows. Las 22 pruebas automáticas pasan en Linux. La CI de GitHub ejecutará la batería
completa en `windows-latest` en cada cambio.

## Pendiente de validar en Windows 10/11 (no declarado como terminado)

Estos componentes son específicos de Windows. No se han podido ejecutar en el entorno
de desarrollo:

- [ ] Recuperación del SCM y privilegios recortados del servicio.
- [ ] Tubería `\\.\pipe\SylredAV`: DACL, identidad del cliente y rechazo sin elevar.
- [ ] Elevación UAC desde la GUI (restaurar, eliminar, ajustes, iniciar o detener servicio).
- [ ] ACL de `ProgramData\SylredAV` y `quarantine`.
- [ ] Job Object (clamd muere con el servicio) y `MoveFileEx` diferido.
- [ ] Análisis rápido (procesos, claves Run, perfiles), completo (omite WinSxS, pagefile y marcadores de OneDrive) y USB.
- [ ] Descarga de firmas oficiales con FreshClam y recarga de clamd.
- [ ] Notificaciones de la bandeja de Windows y arranque con `--tray` al iniciar sesión.
- [ ] Funcionamiento tras reiniciar Windows.

### Cómo validarlo

```powershell
# 1. Compilar (PowerShell normal)
powershell -ExecutionPolicy Bypass -File .\build.ps1
# 2. Instalar dist\installer\SylredAntivirus-<versión>-x64-setup.exe
# 3. PowerShell COMO ADMINISTRADOR: aceptación automática (+ EICAR con exclusión temporal de Defender)
powershell -ExecutionPolicy Bypass -File .\scripts\windows_acceptance.ps1 -Eicar
# 4. Reiniciar Windows y repetir el paso 3 sin -Eicar
```

### Batería completa de pytest en Windows

Las pruebas de integración escriben EICAR, que Windows Defender borra al instante. Hay
que usar una carpeta base con exclusión **temporal** (solo con su autorización):

```powershell
# PowerShell COMO ADMINISTRADOR, en la carpeta del proyecto
Add-MpPreference -ExclusionPath C:\SylredAV-tests
.\.venv\Scripts\python -m pytest -q --basetemp=C:\SylredAV-tests\run
Remove-MpPreference -ExclusionPath C:\SylredAV-tests
```
