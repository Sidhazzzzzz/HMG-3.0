"""Tests for SQLite schema, append-only triggers, and audit hash chain."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.db import (
    GENESIS_HASH,
    append_audit,
    get_connection,
    init_db,
    verify_audit_chain,
)
from backend.models import (
    AuditVerifyResult,
    EventRecord,
    HoneypotEventIn,
    IncidentRecord,
    QuarantineRecord,
    SettingsUpdate,
)


@pytest.fixture()
def temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create a temporary SQLite database configured via HMG_DB_PATH."""
    db_file = tmp_path / "test_hmg.db"
    monkeypatch.setenv("HMG_DB_PATH", str(db_file))
    init_db()
    return db_file


def test_init_db_creates_expected_tables_and_triggers(temp_db: Path) -> None:
    conn = get_connection()
    try:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert {
            "devices",
            "events",
            "incidents",
            "quarantines",
            "audit_log",
            "settings",
        }.issubset(tables)

        triggers = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            ).fetchall()
        }
        assert {"prevent_audit_update", "prevent_audit_delete"}.issubset(triggers)
    finally:
        conn.close()


def test_append_audit_builds_valid_hash_chain(temp_db: Path) -> None:
    empty_result = verify_audit_chain()
    assert empty_result == {"valid": True, "checked_records": 0, "broken_at_id": None}

    first = append_audit(
        actor="honeypot-ssh",
        action="event_received",
        payload={"source_ip": "10.10.10.10", "target_port": 2222},
    )
    second = append_audit(
        actor="policy-engine",
        action="quarantine_applied",
        payload={"ip": "10.10.10.10", "status": "auto_quarantined"},
    )
    third = append_audit(
        actor="admin",
        action="quarantine_released",
        payload={"ip": "10.10.10.10", "status": "released"},
    )

    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.curr_hash
    assert third.prev_hash == second.curr_hash

    result = verify_audit_chain()
    parsed = AuditVerifyResult.model_validate(result)
    assert parsed.valid is True
    assert parsed.checked_records == 3
    assert parsed.broken_at_id is None


def test_audit_log_blocks_update_and_delete_via_triggers(temp_db: Path) -> None:
    entry = append_audit(
        actor="honeypot-http",
        action="event_received",
        payload={"source_ip": "10.10.10.10", "target_ip": "10.10.10.1"},
    )

    conn = get_connection()
    try:
        with pytest.raises(sqlite3.IntegrityError, match="Audit log is append-only"):
            conn.execute(
                "UPDATE audit_log SET action = 'tampered' WHERE id = ?",
                (entry.id,),
            )

        with pytest.raises(sqlite3.IntegrityError, match="Audit log is append-only"):
            conn.execute(
                "DELETE FROM audit_log WHERE id = ?",
                (entry.id,),
            )
    finally:
        conn.close()


def test_verify_audit_chain_detects_tampering_after_trigger_drop(
    temp_db: Path,
) -> None:
    append_audit(
        actor="sensor",
        action="event_received",
        payload={"source_ip": "10.10.10.10", "port": 22},
    )
    second = append_audit(
        actor="gateway",
        action="auto_quarantined",
        payload={"source_ip": "10.10.10.10", "target_ip": "10.10.20.50"},
    )
    append_audit(
        actor="operator",
        action="incident_reviewed",
        payload={"incident_id": 1, "status": "quarantined"},
    )

    conn = get_connection()
    try:
        with conn:
            conn.execute("DROP TRIGGER prevent_audit_update")
            conn.execute(
                "UPDATE audit_log SET payload_json = ? WHERE id = ?",
                ('{"source_ip":"10.10.10.20"}', second.id),
            )
    finally:
        conn.close()

    result = verify_audit_chain()
    assert result["valid"] is False
    assert result["broken_at_id"] == second.id
    assert result["checked_records"] == 2


def test_models_enforce_utc_iso_timestamps_and_explicit_statuses() -> None:
    event_in = HoneypotEventIn(
        source_ip="10.10.10.10",
        source_port=54321,
        target_ip="10.10.10.1",
        target_port=22,
        honeypot_service="ssh",
        timestamp="2026-12-18T11:23:05+02:00",
    )
    assert event_in.timestamp == "2026-12-18T09:23:05Z"

    event_rec = EventRecord(
        id=1,
        timestamp=event_in.timestamp,
        source_ip=event_in.source_ip,
        source_port=event_in.source_port,
        target_ip=event_in.target_ip,
        target_port=event_in.target_port,
        honeypot_service=event_in.honeypot_service,
    )
    assert event_rec.timestamp.endswith("Z")

    for status in (
        "pending_approval",
        "auto_quarantined",
        "quarantined",
        "dismissed",
        "released",
    ):
        incident = IncidentRecord(
            id=1,
            source_ip="10.10.10.10",
            status=status,
            first_seen="2026-12-18T11:00:00Z",
            last_seen="2026-12-18T11:05:00Z",
        )
        assert incident.status == status

    with pytest.raises(ValidationError):
        IncidentRecord(
            id=1,
            source_ip="10.10.10.10",
            status="unknown_status",
            first_seen="2026-12-18T11:00:00Z",
            last_seen="2026-12-18T11:05:00Z",
        )

    quarantine = QuarantineRecord(
        id=1,
        incident_id=1,
        ip_address="10.10.10.10",
        status="auto_quarantined",
        created_at="2026-12-18T11:05:00Z",
    )
    assert quarantine.status == "auto_quarantined"

    settings = SettingsUpdate(auto_quarantine=False, quarantine_threshold=3)
    assert settings.auto_quarantine is False
    assert settings.quarantine_threshold == 3


def test_partial_unique_index_prevents_duplicate_open_incidents_per_ip(
    temp_db: Path,
) -> None:
    conn = get_connection()
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    source_ip, status, severity, reason, event_count, first_seen, last_seen
                )
                VALUES ('10.10.10.10', 'pending_approval', 'medium', 'first', 1,
                        '2026-12-27T09:00:00Z', '2026-12-27T09:00:00Z')
                """
            )
        with pytest.raises(sqlite3.IntegrityError):
            with conn:
                conn.execute(
                    """
                    INSERT INTO incidents (
                        source_ip, status, severity, reason, event_count, first_seen, last_seen
                    )
                    VALUES ('10.10.10.10', 'auto_quarantined', 'high', 'dup', 2,
                            '2026-12-27T09:00:01Z', '2026-12-27T09:00:01Z')
                    """
                )

        # Once released, a new open incident for the same IP is allowed
        with conn:
            conn.execute(
                "UPDATE incidents SET status = 'released' WHERE source_ip = '10.10.10.10'"
            )
            conn.execute(
                """
                INSERT INTO incidents (
                    source_ip, status, severity, reason, event_count, first_seen, last_seen
                )
                VALUES ('10.10.10.10', 'pending_approval', 'medium', 'reopen', 1,
                        '2026-12-27T09:05:00Z', '2026-12-27T09:05:00Z')
                """
            )
        rows = conn.execute(
            "SELECT status FROM incidents WHERE source_ip = '10.10.10.10' ORDER BY id"
        ).fetchall()
        assert [r["status"] for r in rows] == ["released", "pending_approval"]
    finally:
        conn.close()


def test_init_db_migrates_legacy_duplicate_open_incidents_without_crash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sqlite3 as _sqlite3

    db_file = tmp_path / "legacy_dups.db"
    monkeypatch.setenv("HMG_DB_PATH", str(db_file))

    # Build a legacy incidents table without the partial unique index and insert 2 open rows
    raw = _sqlite3.connect(str(db_file))
    try:
        raw.execute(
            """
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                status TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'high',
                reason TEXT NOT NULL DEFAULT '',
                event_count INTEGER NOT NULL DEFAULT 1,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                decided_by TEXT,
                decided_at TEXT
            )
            """
        )
        raw.execute(
            """
            INSERT INTO incidents (source_ip, status, first_seen, last_seen)
            VALUES ('10.10.10.10', 'pending_approval', '2026-12-27T09:00:00Z', '2026-12-27T09:00:00Z')
            """
        )
        raw.execute(
            """
            INSERT INTO incidents (source_ip, status, first_seen, last_seen)
            VALUES ('10.10.10.10', 'auto_quarantined', '2026-12-27T09:01:00Z', '2026-12-27T09:01:00Z')
            """
        )
        raw.commit()
    finally:
        raw.close()

    # init_db() must migrate older duplicate to dismissed and create unique index cleanly
    init_db()

    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT id, status, decided_by FROM incidents WHERE source_ip = '10.10.10.10' ORDER BY id"
        ).fetchall()
        assert len(rows) == 2
        assert rows[0]["status"] == "dismissed"
        assert rows[0]["decided_by"] == "system:migration"
        assert rows[1]["status"] == "auto_quarantined"

        audit_rows = conn.execute(
            "SELECT actor, action, payload_json FROM audit_log WHERE action = 'duplicate_open_incidents_dismissed'"
        ).fetchall()
        assert len(audit_rows) == 1
        assert audit_rows[0]["actor"] == "system:migration"
    finally:
        conn.close()

