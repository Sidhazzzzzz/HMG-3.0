"""SQLite persistence and tamper-evident audit log for HMG 3.0."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from backend.models import AuditRecord, utc_now_iso

GENESIS_HASH = "GENESIS"
DEFAULT_DB_PATH = "hmg.db"

DEFAULT_SETTINGS: dict[str, Any] = {
    "auto_quarantine": True,
    "quarantine_threshold": 1,
    "honeypot_bind_ip": "10.10.10.1",
    "protected_subnets": ["10.10.20.0/24"],
    "allowlist_ips": ["10.10.10.1", "10.10.20.50"],
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL UNIQUE,
    mac_address TEXT,
    hostname TEXT,
    zone TEXT NOT NULL DEFAULT 'lan',
    status TEXT NOT NULL DEFAULT 'active',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'pending_approval',
            'auto_quarantined',
            'quarantined',
            'dismissed',
            'released'
        )
    ),
    severity TEXT NOT NULL DEFAULT 'high',
    reason TEXT NOT NULL DEFAULT '',
    event_count INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    source_port INTEGER,
    target_ip TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    honeypot_service TEXT NOT NULL,
    event_type TEXT NOT NULL DEFAULT 'connection',
    severity TEXT NOT NULL DEFAULT 'high',
    details_json TEXT NOT NULL DEFAULT '{}',
    incident_id INTEGER REFERENCES incidents(id)
);

CREATE TABLE IF NOT EXISTS quarantines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER REFERENCES incidents(id),
    ip_address TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'auto_quarantined',
            'quarantined',
            'released'
        )
    ),
    rule_handle TEXT,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT 'system',
    released_at TEXT,
    released_by TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    curr_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events(source_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_incident ON events(incident_id);
CREATE INDEX IF NOT EXISTS idx_incidents_source_status ON incidents(source_ip, status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_one_open_per_ip
    ON incidents(source_ip)
    WHERE status IN ('pending_approval', 'auto_quarantined', 'quarantined');
CREATE INDEX IF NOT EXISTS idx_quarantines_ip ON quarantines(ip_address);

CREATE TRIGGER IF NOT EXISTS prevent_audit_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'Audit log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'Audit log is append-only');
END;
"""


def get_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the SQLite database path from argument or HMG_DB_PATH env var."""
    if db_path is not None:
        return Path(db_path)
    return Path(os.environ.get("HMG_DB_PATH", DEFAULT_DB_PATH))


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys and Row factory."""
    resolved = get_db_path(db_path)
    if resolved.parent and str(resolved.parent) != ".":
        resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def canonical_json(payload: Any) -> str:
    """Serialize payload into deterministic canonical JSON."""
    return json.dumps(
        {} if payload is None else payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_audit_hash(
    prev_hash: str,
    timestamp: str,
    actor: str,
    action: str,
    payload_json: str,
) -> str:
    """Compute SHA-256 hash for an audit_log record."""
    material = f"{prev_hash}|{timestamp}|{actor}|{action}|{payload_json}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _migrate_duplicate_open_incidents(
    conn: sqlite3.Connection,
) -> list[dict[str, Any]]:
    """Dismiss older duplicate open incidents per IP before creating the unique index."""
    table_exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'incidents'"
    ).fetchone()
    if not table_exists:
        return []

    dup_rows = conn.execute(
        """
        SELECT id, source_ip FROM incidents
        WHERE status IN ('pending_approval', 'auto_quarantined', 'quarantined')
          AND id NOT IN (
              SELECT MAX(id) FROM incidents
              WHERE status IN ('pending_approval', 'auto_quarantined', 'quarantined')
              GROUP BY source_ip
          )
        ORDER BY id ASC
        """
    ).fetchall()
    if not dup_rows:
        return []

    now = utc_now_iso()
    dup_ids = [int(r["id"]) for r in dup_rows]
    placeholders = ",".join("?" for _ in dup_ids)
    with conn:
        conn.execute(
            f"""
            UPDATE incidents
            SET status = 'dismissed', decided_by = 'system:migration', decided_at = ?
            WHERE id IN ({placeholders})
            """,
            [now, *dup_ids],
        )
    return [{"id": int(r["id"]), "source_ip": str(r["source_ip"])} for r in dup_rows]


def init_db(db_path: str | Path | None = None) -> None:
    """Create all tables, indexes, append-only triggers, and default settings if missing."""
    migrated_dups: list[dict[str, Any]] = []
    conn = get_connection(db_path)
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        migrated_dups = _migrate_duplicate_open_incidents(conn)
        with conn:
            conn.executescript(SCHEMA_SQL)
            now = utc_now_iso()
            for key, value in DEFAULT_SETTINGS.items():
                conn.execute(
                    """
                    INSERT OR IGNORE INTO settings (key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    """,
                    (key, canonical_json(value), now),
                )
    finally:
        conn.close()

    if migrated_dups:
        append_audit(
            actor="system:migration",
            action="duplicate_open_incidents_dismissed",
            payload={
                "dismissed_ids": [r["id"] for r in migrated_dups],
                "source_ips": sorted({r["source_ip"] for r in migrated_dups}),
            },
            db_path=db_path,
        )


def append_audit(
    actor: str,
    action: str,
    payload: Any,
    db_path: str | Path | None = None,
) -> AuditRecord:
    """Append a hash-chained record to audit_log and return it."""
    timestamp = utc_now_iso()
    payload_json = canonical_json(payload)

    conn = get_connection(db_path)
    try:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE;")
        try:
            row = conn.execute(
                "SELECT curr_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["curr_hash"] if row is not None else GENESIS_HASH
            curr_hash = compute_audit_hash(
                prev_hash=prev_hash,
                timestamp=timestamp,
                actor=actor,
                action=action,
                payload_json=payload_json,
            )
            cursor = conn.execute(
                """
                INSERT INTO audit_log (
                    timestamp, actor, action, payload_json, prev_hash, curr_hash
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (timestamp, actor, action, payload_json, prev_hash, curr_hash),
            )
            row_id = cursor.lastrowid
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise

        return AuditRecord(
            id=int(row_id),
            timestamp=timestamp,
            actor=actor,
            action=action,
            payload_json=payload_json,
            prev_hash=prev_hash,
            curr_hash=curr_hash,
        )
    finally:
        conn.close()


def verify_audit_chain(db_path: str | Path | None = None) -> dict[str, Any]:
    """Verify the entire audit_log hash chain from GENESIS onward."""
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, actor, action, payload_json, prev_hash, curr_hash
            FROM audit_log
            ORDER BY id ASC
            """
        ).fetchall()

        expected_prev_hash = GENESIS_HASH
        checked_records = 0

        for row in rows:
            checked_records += 1
            row_id = int(row["id"])

            if row["prev_hash"] != expected_prev_hash:
                return {
                    "valid": False,
                    "checked_records": checked_records,
                    "broken_at_id": row_id,
                }

            expected_curr_hash = compute_audit_hash(
                prev_hash=row["prev_hash"],
                timestamp=row["timestamp"],
                actor=row["actor"],
                action=row["action"],
                payload_json=row["payload_json"],
            )
            if row["curr_hash"] != expected_curr_hash:
                return {
                    "valid": False,
                    "checked_records": checked_records,
                    "broken_at_id": row_id,
                }

            expected_prev_hash = row["curr_hash"]

        return {
            "valid": True,
            "checked_records": checked_records,
            "broken_at_id": None,
        }
    finally:
        conn.close()
