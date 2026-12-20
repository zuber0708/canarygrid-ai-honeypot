from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(os.getenv("CANARYGRID_DB", "canarygrid.db"))
_LOCK = threading.Lock()

CANARY_TOKENS = [
    {
        "id": "aws-access-key",
        "name": "Fake cloud access key",
        "location": "/.env",
        "description": "Planted in the decoy environment file",
    },
    {
        "id": "db-backup-token",
        "name": "Fake database backup token",
        "location": "/backup.sql",
        "description": "Planted in the decoy database dump",
    },
    {
        "id": "internal-api-key",
        "name": "Fake internal API key",
        "location": "/api/internal/config",
        "description": "Planted in the decoy internal configuration",
    },
    {
        "id": "payroll-document",
        "name": "Fake payroll document",
        "location": "/files/payroll-2026.xlsx",
        "description": "Planted document canary",
    },
]


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK, _connect() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                payload_length INTEGER NOT NULL,
                payload_entropy REAL NOT NULL,
                flags_json TEXT NOT NULL,
                username TEXT,
                password_fingerprint TEXT,
                password_length INTEGER,
                common_password INTEGER NOT NULL DEFAULT 0,
                canary_id TEXT,
                intent TEXT NOT NULL,
                confidence REAL NOT NULL,
                risk_score INTEGER NOT NULL,
                mitre_id TEXT NOT NULL,
                mitre_name TEXT NOT NULL,
                explanation_json TEXT NOT NULL,
                probabilities_json TEXT NOT NULL
            )
            """
        )
        connection.execute("CREATE INDEX IF NOT EXISTS idx_events_fingerprint ON events(fingerprint)")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at)")


def fingerprint(source_ip: str, user_agent: str) -> str:
    return hashlib.sha256(f"{source_ip}|{user_agent}".encode()).hexdigest()[:20]


def session_context(fp: str) -> dict[str, Any]:
    init_db()
    with _connect() as connection:
        row = connection.execute(
            """
            SELECT COUNT(*) AS events,
                   COUNT(DISTINCT path) AS unique_paths,
                   SUM(CASE WHEN username IS NOT NULL THEN 1 ELSE 0 END) AS login_attempts,
                   SUM(CASE WHEN canary_id IS NOT NULL OR path IN ('/.env','/backup.sql','/api/internal/config','/.git/config') THEN 1 ELSE 0 END) AS sensitive_hits,
                   MAX(created_at) AS last_seen
            FROM events WHERE fingerprint = ?
            """,
            (fp,),
        ).fetchone()
    last_seen = row["last_seen"]
    rapid = False
    if last_seen:
        previous = datetime.fromisoformat(last_seen)
        rapid = (datetime.now(timezone.utc) - previous).total_seconds() < 10
    return {
        "events": int(row["events"] or 0),
        "unique_paths": int(row["unique_paths"] or 0),
        "login_attempts": int(row["login_attempts"] or 0),
        "sensitive_hits": int(row["sensitive_hits"] or 0),
        "rapid": rapid,
    }


def insert_event(event: dict[str, Any]) -> int:
    init_db()
    columns = [
        "created_at", "source_ip", "fingerprint", "method", "path", "user_agent",
        "status_code", "payload_length", "payload_entropy", "flags_json", "username",
        "password_fingerprint", "password_length", "common_password", "canary_id",
        "intent", "confidence", "risk_score", "mitre_id", "mitre_name",
        "explanation_json", "probabilities_json",
    ]
    placeholders = ", ".join("?" for _ in columns)
    with _LOCK, _connect() as connection:
        cursor = connection.execute(
            f"INSERT INTO events ({', '.join(columns)}) VALUES ({placeholders})",
            [event[column] for column in columns],
        )
        return int(cursor.lastrowid)


def _decode(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    item["flags"] = json.loads(item.pop("flags_json"))
    item["explanation"] = json.loads(item.pop("explanation_json"))
    item["probabilities"] = json.loads(item.pop("probabilities_json"))
    item["common_password"] = bool(item["common_password"])
    return item


def list_events(limit: int = 100) -> list[dict[str, Any]]:
    init_db()
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),)
        ).fetchall()
    return [_decode(row) for row in rows]


def list_sessions(limit: int = 50) -> list[dict[str, Any]]:
    init_db()
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT fingerprint, source_ip, user_agent,
                   COUNT(*) AS event_count,
                   COUNT(DISTINCT path) AS unique_paths,
                   SUM(CASE WHEN username IS NOT NULL THEN 1 ELSE 0 END) AS login_attempts,
                   SUM(CASE WHEN canary_id IS NOT NULL THEN 1 ELSE 0 END) AS canary_hits,
                   MAX(risk_score) AS max_risk,
                   AVG(confidence) AS avg_confidence,
                   MIN(created_at) AS first_seen,
                   MAX(created_at) AS last_seen
            FROM events
            GROUP BY fingerprint
            ORDER BY max_risk DESC, last_seen DESC
            LIMIT ?
            """,
            (max(1, min(limit, 200)),),
        ).fetchall()
        sessions = [dict(row) for row in rows]
        for session in sessions:
            latest = connection.execute(
                "SELECT intent, mitre_id, mitre_name FROM events WHERE fingerprint = ? ORDER BY risk_score DESC, id DESC LIMIT 1",
                (session["fingerprint"],),
            ).fetchone()
            session.update(dict(latest))
            session["avg_confidence"] = round(float(session["avg_confidence"] or 0), 4)
    return sessions


def stats() -> dict[str, Any]:
    init_db()
    with _connect() as connection:
        total = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        sessions = connection.execute("SELECT COUNT(DISTINCT fingerprint) FROM events").fetchone()[0]
        canaries = connection.execute("SELECT COUNT(*) FROM events WHERE canary_id IS NOT NULL").fetchone()[0]
        critical = connection.execute("SELECT COUNT(*) FROM events WHERE risk_score >= 85").fetchone()[0]
        intents = connection.execute(
            "SELECT intent, COUNT(*) AS count FROM events GROUP BY intent ORDER BY count DESC"
        ).fetchall()
        paths = connection.execute(
            "SELECT path, COUNT(*) AS count FROM events GROUP BY path ORDER BY count DESC LIMIT 8"
        ).fetchall()
    return {
        "total_events": int(total),
        "sessions": int(sessions),
        "canary_hits": int(canaries),
        "critical_events": int(critical),
        "intents": [dict(row) for row in intents],
        "top_paths": [dict(row) for row in paths],
        "canary_tokens": CANARY_TOKENS,
    }


def clear_events() -> int:
    init_db()
    with _LOCK, _connect() as connection:
        cursor = connection.execute("DELETE FROM events")
        return int(cursor.rowcount)
