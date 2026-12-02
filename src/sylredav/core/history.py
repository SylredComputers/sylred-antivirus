"""Historial persistente (SQLite): análisis, amenazas, cuarentena y actualizaciones."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    targets TEXT NOT NULL,
    started REAL NOT NULL,
    finished REAL,
    status TEXT NOT NULL,              -- running | completed | cancelled | failed
    files INTEGER NOT NULL DEFAULT 0,
    threats INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    message TEXT
);
CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scans(id),
    source TEXT NOT NULL,              -- scan | resident
    path TEXT NOT NULL,
    signature TEXT NOT NULL,
    detected REAL NOT NULL,
    status TEXT NOT NULL,              -- detected | quarantined | deleted | ignored | restored | missing
    quarantine_id INTEGER,
    updated REAL
);
CREATE INDEX IF NOT EXISTS threats_status ON threats(status);
CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id INTEGER,
    original_path TEXT NOT NULL,
    signature TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    stored_name TEXT NOT NULL UNIQUE,
    quarantined REAL NOT NULL,
    status TEXT NOT NULL,              -- stored | restored | deleted
    updated REAL
);
CREATE TABLE IF NOT EXISTS updates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started REAL NOT NULL,
    finished REAL NOT NULL,
    success INTEGER NOT NULL,
    updated INTEGER NOT NULL,
    code INTEGER NOT NULL,
    message TEXT NOT NULL,
    versions TEXT,
    trigger TEXT NOT NULL
);
"""


class History:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None,
                                   timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA)
        # Análisis que quedaron "running" por un apagado brusco
        self._db.execute("UPDATE scans SET status='failed', message='Interrumpido' "
                         "WHERE status='running'")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _x(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, args)

    def _rows(self, sql: str, args: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    # --- análisis
    def scan_started(self, kind: str, targets: list[str]) -> int:
        return self._x("INSERT INTO scans(kind, targets, started, status) VALUES (?,?,?,?)",
                       (kind, json.dumps(targets, ensure_ascii=False), time.time(),
                        "running")).lastrowid

    def scan_finished(self, scan_id: int, status: str, files: int, threats: int,
                      errors: int, message: str | None = None) -> None:
        self._x("UPDATE scans SET finished=?, status=?, files=?, threats=?, errors=?, "
                "message=? WHERE id=?",
                (time.time(), status, files, threats, errors, message, scan_id))

    def scans(self, limit: int = 200) -> list[dict]:
        rows = self._rows("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["targets"] = json.loads(r["targets"])
        return rows

    def last_scan(self) -> dict | None:
        rows = self._rows("SELECT * FROM scans WHERE status!='running' ORDER BY id DESC LIMIT 1")
        return rows[0] if rows else None

    # --- amenazas
    def add_threat(self, path: str, signature: str, source: str,
                   scan_id: int | None = None) -> int:
        with self._lock:
            # No duplicar la misma detección pendiente
            row = self._db.execute(
                "SELECT id FROM threats WHERE path=? AND signature=? AND status='detected'",
                (path, signature)).fetchone()
            if row:
                return row["id"]
            return self._db.execute(
                "INSERT INTO threats(scan_id, source, path, signature, detected, status) "
                "VALUES (?,?,?,?,?, 'detected')",
                (scan_id, source, path, signature, time.time())).lastrowid

    def threat(self, threat_id: int) -> dict | None:
        rows = self._rows("SELECT * FROM threats WHERE id=?", (threat_id,))
        return rows[0] if rows else None

    def set_threat_status(self, threat_id: int, status: str,
                          quarantine_id: int | None = None) -> None:
        self._x("UPDATE threats SET status=?, quarantine_id=COALESCE(?, quarantine_id), "
                "updated=? WHERE id=?", (status, quarantine_id, time.time(), threat_id))

    def threats(self, active_only: bool = False, limit: int = 1000) -> list[dict]:
        if active_only:
            return self._rows("SELECT * FROM threats WHERE status='detected' "
                              "ORDER BY id DESC LIMIT ?", (limit,))
        return self._rows("SELECT * FROM threats ORDER BY id DESC LIMIT ?", (limit,))

    def threat_counts(self) -> dict:
        with self._lock:
            r = self._db.execute(
                "SELECT COUNT(*) total, SUM(status='detected') active, "
                "SUM(status='quarantined') quarantined FROM threats").fetchone()
        return {"total": r["total"] or 0, "active": r["active"] or 0,
                "quarantined": r["quarantined"] or 0}

    # --- cuarentena
    def add_quarantine(self, threat_id: int | None, original: str, signature: str,
                       sha256: str, size: int, stored_name: str) -> int:
        return self._x(
            "INSERT INTO quarantine(threat_id, original_path, signature, sha256, size, "
            "stored_name, quarantined, status) VALUES (?,?,?,?,?,?,?, 'stored')",
            (threat_id, original, signature, sha256, size, stored_name, time.time())).lastrowid

    def quarantine_item(self, qid: int) -> dict | None:
        rows = self._rows("SELECT * FROM quarantine WHERE id=?", (qid,))
        return rows[0] if rows else None

    def set_quarantine_status(self, qid: int, status: str) -> None:
        self._x("UPDATE quarantine SET status=?, updated=? WHERE id=?",
                (status, time.time(), qid))

    def quarantine_items(self, include_removed: bool = False) -> list[dict]:
        if include_removed:
            return self._rows("SELECT * FROM quarantine ORDER BY id DESC")
        return self._rows("SELECT * FROM quarantine WHERE status='stored' ORDER BY id DESC")

    # --- actualizaciones
    def add_update(self, result: dict, trigger: str) -> int:
        return self._x(
            "INSERT INTO updates(started, finished, success, updated, code, message, "
            "versions, trigger) VALUES (?,?,?,?,?,?,?,?)",
            (result["started"], result["finished"], int(result["success"]),
             int(result["updated"]), result["code"], result["message"],
             json.dumps(result.get("versions") or {}), trigger)).lastrowid

    def updates(self, limit: int = 100) -> list[dict]:
        rows = self._rows("SELECT * FROM updates ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["versions"] = json.loads(r["versions"] or "{}")
        return rows

    def last_update(self, success_only: bool = False) -> dict | None:
        if success_only:
            rows = self._rows("SELECT * FROM updates WHERE success=1 ORDER BY id DESC LIMIT 1")
        else:
            rows = self._rows("SELECT * FROM updates ORDER BY id DESC LIMIT 1")
        return rows[0] if rows else None
