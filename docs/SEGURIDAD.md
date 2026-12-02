# Seguridad de la aplicación

| Requisito | Implementación |
|---|---|
| Mínimos privilegios | La GUI se ejecuta como el usuario. El servicio usa LocalSystem (lo necesita para leer y aislar archivos de cualquier perfil), pero con `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO` su token conserva solo 5 privilegios. Todos los demás se eliminan. |
| Autorización | Las operaciones destructivas o de configuración solo se aceptan si el token del cliente de la tubería pertenece a Administradores **con UAC elevado** (`ImpersonateNamedPipeClient` + `CheckTokenMembership`). Un administrador sin elevar no basta. |
| IPC | Tubería con DACL explícita (SYSTEM y Administradores con control total, usuarios autenticados lectura y escritura, red denegada), `PIPE_REJECT_REMOTE_CLIENTS` y `FILE_FLAG_FIRST_PIPE_INSTANCE` contra suplantación. El cliente abre con `SECURITY_IDENTIFICATION`, así que un servidor falso no puede suplantarlo. Mensajes JSON con límite de 16 MB; nunca pickle. |
| Archivos de configuración | `C:\ProgramData\SylredAV` con DACL protegida (sin herencia): solo SYSTEM y Administradores. Escritura atómica y validación estricta. Si un JSON está corrupto se aparta y se usan valores por defecto. |
| Cuarentena | AES-256-GCM con clave aleatoria de 32 bytes (`conf\quarantine.key`, solo SYSTEM y Administradores), datos asociados ligados al nombre del contenedor, SHA-256 del original y restauración que no sobrescribe archivos existentes. |
| No ejecutar archivos sospechosos | Ningún archivo analizado se abre salvo para lectura. La cuarentena guarda solo datos cifrados con extensión `.sqf`. |
| Validación de rutas y parámetros | `validation.py`: rechaza `\\?\`, `\\.\`, UNC, flujos alternativos `archivo:flujo`, nombres reservados (`CON`, `NUL`…), saltos de línea, NUL y rutas relativas. Los enteros se comprueban por rango y la lista de comandos es cerrada. |
| Inyección de comandos | `subprocess` siempre con lista de argumentos y ejecutables de la carpeta de instalación, nunca `shell=True`. Las rutas que se escriben en los `.conf` se rechazan si contienen comillas o saltos de línea. |
| Motor aislado de la red | clamd escucha solo en `127.0.0.1`. Usa `TemporaryDirectory` propio y protegido para extraer comprimidos. Así esa extracción no ocurre en carpetas vigiladas. |
| Procesos huérfanos | clamd va dentro de un Job Object `KILL_ON_JOB_CLOSE`: si el servicio cae, clamd cae con él. Al arrancar se terminan los clamd huérfanos de la propia instalación. |
| Integridad de ClamAV | SHA-256 del ZIP oficial fijado en `fetch_clamav.ps1`, y verificación GPG opcional. FreshClam verifica la firma digital de cada base (`CVDCertsDirectory`). |
| Windows Defender | No se toca. Las pruebas EICAR solo añaden una exclusión temporal si el usuario la confirma, y la quitan al terminar. |

## Riesgos conocidos y mejoras previstas

1. **clamd hereda LocalSystem.** ClamAV procesa archivos no confiables (en 2026 hubo varios CVE en los analizadores de ZIP). Mejora prevista: ejecutar clamd con un token restringido y nivel de integridad bajo, y enviarle los archivos solo por `INSTREAM`. Mientras tanto, es **imprescindible actualizar ClamAV** con cada versión de parche (cambiar `-Version` y `-Sha256` en `fetch_clamav.ps1`).
2. **Puerto TCP local de clamd.** Cualquier proceso local puede conectarse a clamd y pedirle que analice rutas a las que el usuario no tendría acceso. Solo obtendría si el archivo está infectado, no su contenido. Mitigación prevista: la misma que en el punto 1 (clamd sin privilegios y solo `INSTREAM`).
3. **Análisis personalizado.** Un usuario estándar puede pedir al servicio analizar rutas ajenas y ver nombres de archivos infectados. Mejora prevista: comprobar el acceso del cliente con su token antes de aceptar las rutas.
4. **Firma de código.** Sin un certificado Authenticode, SmartScreen avisará al instalar y algunos antivirus pueden marcar los ejecutables de PyInstaller. Para distribuir a clientes conviene firmar `SylredAV.exe`, `SylredAVService.exe` y el instalador.
