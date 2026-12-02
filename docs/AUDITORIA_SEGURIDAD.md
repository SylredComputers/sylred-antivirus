# Auditoría de seguridad — Sylred Antivirus 1.0.0

**Fecha:** 02/12/2026 · **Alcance:** código fuente (`src/`), empaquetado (`packaging/`, `build.ps1`, `scripts/`), dependencias de Python y binarios de ClamAV incluidos · **Referencia:** ISO/IEC 27002:2022 (controles tecnológicos aplicables al desarrollo de software) y CWE.

## 1. Sobre ISO 27001 y 27002

- **ISO/IEC 27001** certifica el **sistema de gestión** de seguridad de una organización: políticas, riesgos, auditorías internas. No certifica un programa. Si algún día se quisiera certificar, el sujeto sería Sylred Computers como empresa, no el antivirus.
- **ISO/IEC 27002** es el catálogo de controles de buenas prácticas. Para un producto de software se aplican sobre todo los controles de **desarrollo seguro (8.25 a 8.34)** y los de **vulnerabilidades, criptografía, privilegios y cadena de suministro**. Esta auditoría evalúa el antivirus contra esos controles.

## 2. Métodos utilizados

| Método | Resultado |
|---|---|
| Análisis estático con **bandit 1.9.4** (4.874 líneas) | 1 alta, 6 medias, 14 bajas. Revisadas una a una en el apartado 5. |
| **pip-audit** de `requirements.txt` (PySide6, watchdog, psutil, cryptography, pywin32) | Sin vulnerabilidades conocidas. |
| Avisos de seguridad de ClamAV | **1.5.4 está afectada por 10 CVE** corregidos en la 1.5.5 (18/11/2026). |
| Revisión manual del código y de la arquitectura | Hallazgos H-01 a H-12. |
| Pruebas automáticas existentes (18 en Linux con ClamAV real) y prueba real en Windows 11 | Detectado y corregido el fallo de identificación en la tubería IPC (H-07). |

## 3. Resumen de hallazgos

| ID | Severidad | Hallazgo | Control ISO 27002 | Estado |
|---|---|---|---|---|
| H-01 | **Crítica** | ClamAV 1.5.4 incluido con 10 CVE públicos: desbordamientos de memoria y denegaciones de servicio en los analizadores OLE2, UPX/PE, CHM y yC | 8.8 Vulnerabilidades técnicas | **Corregido en 1.0.1** (ClamAV 1.5.5) |
| H-02 | **Alta** | clamd se ejecuta como LocalSystem. Un archivo malicioso que explote el motor obtendría control total del equipo | 8.2 Privilegios · 8.27 Arquitectura segura | Pendiente (fase 2) |
| H-03 | **Alta** | No hay aviso de nueva versión del programa: los usuarios se quedarían con un ClamAV vulnerable | 8.8 · 8.19 | **Corregido en 1.0.1** (falta configurar `UPDATE_REPO`) |
| H-04 | Media | Un usuario sin privilegios puede leer registros, eventos y amenazas con rutas de otros usuarios del equipo | 8.3 Restricción de acceso · 5.34 Privacidad | Pendiente |
| H-05 | Media | Un análisis personalizado de un usuario sin privilegios se ejecuta como SYSTEM: puede revelar nombres de archivos infectados en carpetas ajenas | 8.3 | Pendiente |
| H-06 | Media | clamd escucha en 127.0.0.1:3310 sin autenticación: cualquier proceso local puede usarlo | 8.20 Seguridad de redes · 8.27 | Pendiente (fase 2, con H-02) |
| H-07 | Media | Errores de API de Windows no detectados antes de publicar (falta de pruebas en Windows) | 8.29 Pruebas de seguridad · 8.31 Entornos | **Corregido** el fallo y añadida CI en `windows-latest` |
| H-08 | Media | Dependencias con rangos de versión, sin fijar ni verificar por hash | 5.21 Cadena de suministro · 8.28 | **Corregido en 1.0.1** (`*.lock` con hashes, pip-audit semanal) |
| H-09 | Media | Ejecutables e instalador sin firma Authenticode | 8.19 · 8.32 Gestión de cambios | Pendiente (requiere certificado) |
| H-10 | Baja | Clave de cuarentena en archivo protegido solo por ACL, sin DPAPI | 8.24 Criptografía | Pendiente |
| H-11 | Baja | La firma GPG del ZIP de ClamAV se comprueba solo si GnuPG está instalado (el SHA-256 sí es obligatorio) | 5.21 | Pendiente |
| H-12 | Baja | Faltan `LICENSE`, `SECURITY.md` (política de divulgación de vulnerabilidades) y SBOM antes de publicar en GitHub | 5.32 Propiedad intelectual · 8.8 · 6.8 | **Corregido en 1.0.1** salvo SBOM (fase 3) |

## 4. Detalle y corrección propuesta

**H-01 — ClamAV vulnerable (Crítica).** El 18/11/2026 se publicaron ClamAV 1.5.5 y 1.4.7 con 10 fallos corregidos (CVE-2026-76414, -76415, -76417, -76421, -76430, -76515, entre otros) que afectan a todas las versiones hasta la 1.5.4. Un antivirus analiza precisamente archivos hostiles, así que es la superficie de ataque principal.
→ Actualizar `fetch_clamav.ps1` a **1.5.5**. El ZIP oficial descargado de GitHub tiene SHA-256 `90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4`. Después, recompilar y publicar.

**H-02 — clamd con privilegios de SYSTEM (Alta).** Ahora clamd hereda el token del servicio. Combinado con H-01, una vulnerabilidad del motor significa compromiso total del equipo.
→ Fase 2: lanzar clamd con un **token restringido** (sin privilegios, integridad baja, carpeta temporal propia con etiqueta baja) y enviarle los archivos solo por `INSTREAM`. Así el motor no necesita leer el disco y el servicio actúa de intermediario. Requiere pruebas en Windows.

**H-03 — Sin aviso de actualización del programa (Alta).** freshclam actualiza las firmas, pero no el motor ni la aplicación.
→ Que el servicio compare su versión de ClamAV con la publicada en el registro DNS `current.cvd.clamav.net` (ya se consulta) y con la última *Release* de GitHub. Si está desfasada, que la GUI muestre «Hay una versión nueva de Sylred Antivirus» con enlace de descarga. Sin actualización automática silenciosa.

**H-04 — Divulgación de información a usuarios sin privilegios (Media).** `logs.tail`, `events.since`, `threats.list`, `history.*` y `quarantine.list` devuelven rutas completas de cualquier usuario.
→ Asociar cada amenaza al SID del usuario que lanzó el análisis o a cuyo perfil pertenece el archivo, filtrar las respuestas por el SID del cliente y dejar los registros completos solo para administradores.

**H-05 — Análisis de rutas ajenas (Media).** → Validar que el cliente tiene acceso de lectura a cada ruta pedida (comprobación con su token, `AccessCheck`) antes de aceptar un análisis personalizado.

**H-06 — clamd accesible por TCP local (Media).** Windows no permite a clamd usar sockets UNIX. → Se resuelve con H-02 (clamd sin privilegios: aunque otro proceso local lo use, no obtendrá nada que no pueda leer por sí mismo).

**H-07 — Pruebas en Windows (Media).** El error de `ImpersonateNamedPipeClient` (módulo equivocado) llegó al instalador. Ya está corregido y la interfaz funciona.
→ Crear un flujo de **GitHub Actions** en `windows-latest` que, en cada cambio, ejecute pyflakes, las pruebas y la compilación completa con PyInstaller e Inno Setup, y que suba el instalador como artefacto.

**H-08 — Cadena de suministro (Media).** → Generar `requirements.lock` con versiones exactas y hashes (`pip-compile --generate-hashes`) e instalar con `pip install --require-hashes`. Activar Dependabot en GitHub.

**H-09 — Sin firma de código (Media).** SmartScreen avisará y algún antivirus puede marcarlo como sospechoso. → Certificado de firma de código (OV o EV), o **Azure Trusted Signing**, más barato. Firmar los `.exe` y el instalador en el build.

**H-10 — Clave de cuarentena (Baja).** → Cifrar `quarantine.key` con DPAPI de ámbito máquina (`CryptProtectData` con `CRYPTPROTECT_LOCAL_MACHINE`). Si alguien copia la carpeta a otro equipo, no podrá descifrarla.

**H-11 — Verificación GPG opcional (Baja).** → Incluir la clave pública de Talos en el repositorio y hacer obligatoria la verificación en el build de publicación.

**H-12 — Publicación en GitHub (Baja).** → Añadir `LICENSE` (elegida: **MIT** para el código propio; ClamAV mantiene su GPLv2 como programa separado), `SECURITY.md` con un canal privado para reportar vulnerabilidades y un SBOM (CycloneDX) en cada *Release*.

## 5. Resultados de bandit revisados

> En la 1.0.1 se aplicaron las correcciones indicadas. Con `bandit -ll` no quedan avisos medios ni altos sin justificar, y la CI lo comprueba en cada cambio.

| Regla | Dónde | Valoración |
|---|---|---|
| B103 (alta): `chmod 0o666` | `ipc/server.py:87` | **Falso positivo en Windows.** Solo afecta al socket UNIX de desarrollo en Linux. Se limitará a `0o660`. |
| B608: SQL construido con texto | `core/history.py:135/163/182` | **Falso positivo.** El fragmento variable es una cláusula fija elegida por un booleano interno; los datos van siempre como parámetros `?`. Se reescribirá sin f-strings por claridad. |
| B310: `urlopen` | `clamav/freshclam.py:156` | Falso positivo: URL fija `https://database.clamav.net/`. |
| B108: uso de `/tmp` | `targets.py`, `resident.py` | Solo en la rama Linux de desarrollo. No aplica a Windows. |
| B603/B404: subprocess | supervisor, freshclam, elevación | Aceptado: lista de argumentos, ejecutables fijos de la instalación, nunca `shell=True`. |
| B110/B112: `except: pass` | 7 puntos | Aceptado en limpieza de recursos. Se añadirá registro en modo depuración. |
| B101: `assert` | `clamav/clamd_client.py:184` | Se sustituirá por una comprobación explícita: `python -O` elimina los `assert`. |

## 6. Controles que ya se cumplen

| Control | Evidencia |
|---|---|
| 8.2 / 8.18 Privilegios | GUI sin privilegios; operaciones críticas solo para procesos **elevados por UAC**, comprobado en el token del cliente. Servicio limitado a 5 privilegios. |
| 8.3 Restricción de acceso | `ProgramData\SylredAV` y la cuarentena: solo SYSTEM y Administradores (DACL protegida). |
| 8.7 Protección contra malware | Convive con Windows Defender sin desactivarlo. La cuarentena cifra y neutraliza las muestras. |
| 8.15 Registro | Registros con rotación del servicio, clamd y freshclam; historial en SQLite; Visor de eventos. |
| 8.20 Redes | clamd solo en loopback; tubería IPC con red denegada y `PIPE_REJECT_REMOTE_CLIENTS`. |
| 8.24 Criptografía | AES-256-GCM con etiqueta de integridad y datos asociados; SHA-256 del original. |
| 8.26 / 8.28 Codificación segura | Validación estricta de rutas (dispositivos, UNC, ADS, nombres reservados), IPC en JSON sin pickle, lista cerrada de comandos, sin `shell=True`, escritura atómica. |
| 8.29 Pruebas | 18 pruebas automáticas con ClamAV real, EICAR, manipulación de cuarentena, denegación de acceso y recuperación ante caídas del motor. |
| 5.21 Cadena de suministro | SHA-256 del ZIP oficial de ClamAV fijado en el script; FreshClam verifica la firma digital de cada base. |

## 7. Plan de corrección

| Fase | Contenido | Hallazgos |
|---|---|---|
| **1 — Antes de publicar en GitHub** | ClamAV 1.5.5, LICENSE, SECURITY.md, aviso de versión desfasada, limpieza de bandit, dependencias con hash, GitHub Actions en Windows | H-01, H-03, H-07, H-08, H-12 y apartado 5 |
| **2 — Siguiente versión** | Filtrar datos por usuario, comprobar acceso a rutas, clamd con token restringido y solo INSTREAM, DPAPI | H-02, H-04, H-05, H-06, H-10 |
| **3 — Distribución pública** | Firma de código, GPG obligatoria, SBOM | H-09, H-11 |
