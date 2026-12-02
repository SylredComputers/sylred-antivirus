"""Utilidades específicas de Windows (pywin32). Todas fallan de forma segura en otros SO."""
import os

IS_WINDOWS = os.name == "nt"
