# Política de seguridad

## Versiones con soporte

Solo la **última versión publicada** en *Releases* recibe correcciones de seguridad.
Cada versión incluye una versión concreta de ClamAV (ver `packaging/clamav.json`). Cuando
Cisco Talos publica un parche de seguridad de ClamAV, se publica una versión nueva de
Sylred Antivirus con ese parche. El programa avisa en el panel cuando hay una versión
nueva disponible.

## Cómo informar de una vulnerabilidad

**No abras un *issue* público.** Usa el aviso privado de GitHub:

1. Pestaña **Security** del repositorio, luego **Report a vulnerability**.
2. Describe el problema, la versión afectada y, si puedes, los pasos para reproducirlo.

Compromisos de respuesta:

- Acuse de recibo en un máximo de **7 días**.
- Evaluación inicial y severidad (CVSS) en un máximo de **14 días**.
- Corrección publicada lo antes posible según la gravedad, y crédito al informante si lo desea.

## Fuera de alcance

- Vulnerabilidades del propio motor ClamAV: infórmalas a Cisco Talos en <https://github.com/Cisco-Talos/clamav/security>. Aquí se tratan solo cuando afectan a la integración con Sylred Antivirus.
- Detecciones o falsos positivos de firmas: repórtalos en <https://www.clamav.net/reports/fp>.
- Las limitaciones documentadas en `docs/PROTECCION_RESIDENTE.md` y `docs/SEGURIDAD.md`.

## Pruebas responsables

No pruebes contra equipos de terceros. Las muestras deben ser inofensivas (por ejemplo EICAR).
