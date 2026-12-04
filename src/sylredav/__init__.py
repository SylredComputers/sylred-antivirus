"""Sylred Antivirus — antivirus gratuito para Windows basado en ClamAV."""

APP_NAME = "Sylred Antivirus"
APP_ID = "SylredAV"
VENDOR = "Sylred Computers"
__version__ = "1.0.2"

# Repositorio de GitHub (propietario/nombre) donde se publican las versiones.
# Vacío = no se comprueba si hay versiones nuevas del programa.
UPDATE_REPO = "SylredComputers/sylred-antivirus"

SERVICE_NAME = "SylredAV"
SERVICE_DISPLAY_NAME = "Sylred Antivirus - Servicio de protección"
SERVICE_DESCRIPTION = (
    "Gestiona el motor ClamAV, las actualizaciones de firmas (FreshClam), "
    "la protección residente y la cuarentena de Sylred Antivirus."
)
