# Protección residente: lo que hace y lo que no

## Lo que implementa esta versión

`core/resident.py` usa `ReadDirectoryChangesW` (biblioteca *watchdog*) desde el servicio para vigilar:

- En cada perfil: Descargas, Escritorio, Documentos, `AppData\Local\Temp` y la carpeta Inicio.
- `C:\Windows\Temp` y la carpeta Inicio común (`ProgramData`).
- Las unidades extraíbles en cuanto se conectan, con análisis completo opcional al insertarlas.
- Las carpetas adicionales que configure el administrador.

Cuando se crea, modifica o renombra un archivo, se espera a que deje de cambiar (2 s), se
analiza con clamd y, si es malicioso, se envía a cuarentena (o solo se avisa, según la
configuración). Las descargas parciales (`.crdownload`, `.part`…) se analizan al renombrarse.

## Lo que NO hace (y por qué)

**No es protección «on-access» a nivel de sistema.** No intercepta la apertura ni la
ejecución de un archivo, así que:

- Hay una ventana de 2 a 3 segundos entre que un archivo se escribe y se aísla. Un malware que se ejecute de inmediato puede actuar antes.
- No cubre ubicaciones no vigiladas, ni código que solo vive en memoria, ni scripts en línea de comandos.
- Si hay una ráfaga enorme de cambios, Windows puede desbordar el búfer de notificaciones y perder eventos (`dropped` en el estado).

`clamonacc`, el componente «on-access» de ClamAV, **solo existe para Linux** (usa fanotify). En Windows no hay equivalente en ClamAV.

## Qué haría falta para un «on-access» real en Windows

| Requisito | Detalle |
|---|---|
| Controlador minifiltro (Filter Manager) | Driver de kernel en C/C++ (WDK) que intercepte `IRP_MJ_CREATE` / `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` y consulte al servicio antes de permitir abrir o ejecutar. |
| Altitud asignada por Microsoft | Rango 320000–329999 (FSFilter Anti-Virus), solicitada a Microsoft. |
| Firma de drivers | Certificado **EV** de firma de código y firma por atestación o HLK en el **Partner Center** (Windows Hardware Dev Center). Sin esto Windows 10/11 no carga el driver. |
| Comunicación kernel-usuario | `FltCreateCommunicationPort` hacia el servicio, con caché de veredictos y tiempos de espera para no bloquear el sistema. |
| ELAM / proceso protegido (opcional) | Exige ser miembro de la **Microsoft Virus Initiative (MVI)**. |
| Registro en el Centro de seguridad | Que Windows muestre «Sylred» como antivirus (y desactive Defender) también exige MVI. **No se hace**: Defender sigue activo. |

Recomendación: mantener Defender activo como protección en tiempo real del sistema y
usar Sylred Antivirus como segunda capa (análisis bajo demanda, USB, carpetas de riesgo).
El minifiltro sería una fase 2 con presupuesto para el certificado EV, que cuesta unos
cientos de euros al año.
