"""Protocolo IPC: mensajes JSON con prefijo de longitud (4 bytes, big-endian).

Nunca se usa pickle ni nada que pueda ejecutar código al deserializar.
"""
from __future__ import annotations

import json
import struct
from typing import Any, Callable

MAX_MESSAGE = 16 * 1024 * 1024


class ProtocolError(Exception):
    pass


def encode(obj: Any) -> bytes:
    data = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
    if len(data) > MAX_MESSAGE:
        raise ProtocolError("Mensaje demasiado grande")
    return struct.pack("!I", len(data)) + data


def read_message(read_exact: Callable[[int], bytes]) -> Any:
    header = read_exact(4)
    (length,) = struct.unpack("!I", header)
    if length > MAX_MESSAGE:
        raise ProtocolError("Mensaje demasiado grande")
    try:
        return json.loads(read_exact(length).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("Mensaje mal formado") from exc


def parse_request(msg: Any) -> tuple[str, dict]:
    if not isinstance(msg, dict) or not isinstance(msg.get("cmd"), str):
        raise ProtocolError("Petición no válida")
    args = msg.get("args") or {}
    if not isinstance(args, dict):
        raise ProtocolError("Argumentos no válidos")
    if len(msg["cmd"]) > 64:
        raise ProtocolError("Comando no válido")
    return msg["cmd"], args
