"""Sliding-window event correlation, explainable scoring, and containment policy."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.containment import PROTECTED_SERVER_IP, quarantine_ip
from backend.db import append_audit, canonical_json, get_connection
from backend.models import HoneypotEventIn, normalize_utc_iso, utc_now_iso

logger = logging.getLogger("hmg.engine")

CORRELATION_WINDOW_SECONDS = 300
HTTP_SENSITIVE_PATHS = frozenset(
    {"/admin", "/login", "/.env", "/backup.sql", "/api/patients"}
)
SSH_RECON_PREFIXES = (
    "cat /etc/passwd",
    "wget",
    "curl",
    "uname",
    "ps aux",
    "ifconfig",
    "ip a",
)

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _parse_utc_dt(value: str) -> datetime:
    normalized = normalize_utc_iso(value)
    return datetime.fromisoformat(normalized.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )


def _append_unique(target: list[str], value: Any) -> None:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned and cleaned not in target:
            target.append(cleaned)


def _is_http_event(event: dict[str, Any]) -> bool:
    service = str(event.get("honeypot_service", "")).lower()
    etype = str(event.get("event_type", "")).lower()
    return service == "http_decoy" or etype.startswith("http_")


def _is_ssh_recon_command(command: str) -> bool:
    lowered = command.strip().lower()
    if not lowered:
        return False
    if "cat /etc/passwd" in lowered:
        return True
    return any(
        lowered == prefix or lowered.startswith(prefix + " ")
        for prefix in SSH_RECON_PREFIXES
    )


def evaluate_risk(events: list[dict[str, Any]]) -> tuple[int, list[dict[str, Any]]]:
    """Evaluate explainable rule-based risk score (0-100) for correlated events."""
    triggered: list[dict[str, Any]] = []

    http_events = [ev for ev in events if _is_http_event(ev)]
    http_sensitive_hit = any(
        str((ev.get("details") or {}).get("path", "")).rstrip("/") in HTTP_SENSITIVE_PATHS
        or str((ev.get("details") or {}).get("path", "")) in HTTP_SENSITIVE_PATHS
        for ev in http_events
    )
    if http_sensitive_hit:
        triggered.append(
            {
                "rule_id": "http_sensitive_path",
                "points": 25,
                "reason": "Probed sensitive HTTP portal paths",
                "mitre_id": "T1595 / T1190",
                "mitre_name": "Active Scanning / Exploit Public-Facing Application",
            }
        )

    if len(http_events) >= 3:
        triggered.append(
            {
                "rule_id": "http_multiple_probes",
                "points": 20,
                "reason": f"Performed {len(http_events)} HTTP probes within 5 minutes",
                "mitre_id": "T1595.003",
                "mitre_name": "Wordlist Scanning",
            }
        )

    ssh_login_hit = any(
        ev.get("event_type") == "ssh_login_attempt" for ev in events
    )
    if ssh_login_hit:
        triggered.append(
            {
                "rule_id": "ssh_login_attempt",
                "points": 35,
                "reason": "Attempted SSH authentication against deception host",
                "mitre_id": "T1110",
                "mitre_name": "Brute Force",
            }
        )

    ssh_recon_hit = any(
        ev.get("event_type") == "ssh_command"
        and _is_ssh_recon_command(str((ev.get("details") or {}).get("command", "")))
        for ev in events
    )
    if ssh_recon_hit:
        triggered.append(
            {
                "rule_id": "ssh_post_login_recon",
                "points": 45,
                "reason": "Executed post-login SSH discovery or payload download command",
                "mitre_id": "T1059 / T1082",
                "mitre_name": "Command and Scripting Interpreter / System Information Discovery",
            }
        )

    smb_hit = any(
        ev.get("event_type") == "smb_probe"
        or str(ev.get("honeypot_service", "")).lower() == "smb_decoy"
        for ev in events
    )
    if smb_hit:
        triggered.append(
            {
                "rule_id": "smb_share_probe",
                "points": 30,
                "reason": "Probed SMB network file shares",
                "mitre_id": "T1021.002",
                "mitre_name": "SMB/Windows Admin Shares",
            }
        )

    total_score = min(100, sum(int(rule["points"]) for rule in triggered))
    return total_score, triggered


def extract_iocs(events: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Extract deduplicated IOCs across all correlated events."""
    iocs: dict[str, list[str]] = {
        "ips": [],
        "paths": [],
        "urls": [],
        "usernames": [],
        "commands": [],
        "shares": [],
        "user_agents": [],
    }

    for ev in events:
        _append_unique(iocs["ips"], ev.get("source_ip"))
        _append_unique(iocs["ips"], ev.get("target_ip"))
        details = ev.get("details") or {}

        _append_unique(iocs["paths"], details.get("path"))
        _append_unique(iocs["user_agents"], details.get("user_agent"))
        _append_unique(iocs["usernames"], details.get("username"))

        creds = details.get("credentials")
        if isinstance(creds, dict):
            for key in ("username", "user", "email"):
                _append_unique(iocs["usernames"], creds.get(key))

        cmd = details.get("command")
        if isinstance(cmd, str) and cmd.strip():
            _append_unique(iocs["commands"], cmd)
            for url in URL_RE.findall(cmd):
                _append_unique(iocs["urls"], url)
            for found_ip in IPV4_RE.findall(cmd):
                _append_unique(iocs["ips"], found_ip)

        shares = details.get("shares")
        if isinstance(shares, list):
            for share in shares:
                _append_unique(iocs["shares"], share)

        for raw_str in details.get("extracted_strings", []) if isinstance(details.get("extracted_strings"), list) else []:
            if isinstance(raw_str, str):
                for found_ip in IPV4_RE.findall(raw_str):
                    _append_unique(iocs["ips"], found_ip)

    return iocs


def extract_mitre_tags(triggered_rules: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Build unique MITRE ATT&CK tags from triggered scoring rules."""
    tags: list[dict[str, str]] = []
    seen: set[str] = set()
    for rule in triggered_rules:
        mitre_id = str(rule["mitre_id"])
        if mitre_id not in seen:
            seen.add(mitre_id)
            tags.append(
                {
                    "id": mitre_id,
                    "name": str(rule["mitre_name"]),
                }
            )
    return tags


def build_owner_summary(
    source_ip: str,
    iocs: dict[str, list[str]],
    triggered_rules: list[dict[str, Any]],
    status: str | None,
) -> str:
    """Create a 1-2 sentence plain-English summary of attacker activity and response."""
    rule_ids = {r["rule_id"] for r in triggered_rules}
    behaviors: list[str] = []

    if "http_sensitive_path" in rule_ids or "http_multiple_probes" in rule_ids:
        sample_paths = ", ".join(iocs["paths"][:3]) or "internal web portal pages"
        behaviors.append(f"probed the clinic web portal ({sample_paths})")

    if "ssh_login_attempt" in rule_ids or "ssh_post_login_recon" in rule_ids:
        if iocs["commands"]:
            sample_cmds = ", ".join(iocs["commands"][:2])
            behaviors.append(
                f"logged into the decoy SSH server and ran commands ({sample_cmds})"
            )
        else:
            behaviors.append("attempted to sign in to the decoy SSH server")

    if "smb_share_probe" in rule_ids:
        sample_shares = ", ".join(iocs["shares"][:3]) or "shared folders"
        behaviors.append(f"searched for network file shares ({sample_shares})")

    if not behaviors:
        behaviors.append("sent suspicious traffic to a decoy service")

    if len(behaviors) == 1:
        activity_phrase = behaviors[0]
    elif len(behaviors) == 2:
        activity_phrase = f"{behaviors[0]} and {behaviors[1]}"
    else:
        activity_phrase = ", ".join(behaviors[:-1]) + f", and {behaviors[-1]}"

    first_sentence = f"Device {source_ip} {activity_phrase}."

    if status == "auto_quarantined":
        second_sentence = (
            f"It was automatically blocked from reaching the protected server ({PROTECTED_SERVER_IP})."
        )
    elif status == "quarantined":
        second_sentence = (
            f"An administrator blocked it from reaching the protected server ({PROTECTED_SERVER_IP})."
        )
    elif status == "pending_approval":
        second_sentence = (
            "It has been flagged for your review before blocking access to the protected server."
        )
    elif status == "released":
        second_sentence = "Its network block has been lifted by an administrator."
    elif status == "dismissed":
        second_sentence = "This alert was reviewed and dismissed."
    else:
        second_sentence = "Activity is currently being monitored at low risk."

    return f"{first_sentence} {second_sentence}"


def get_auto_block_enabled(db_path: str | Path | None = None) -> bool:
    """Read ``auto_block_enabled`` setting from SQLite (default True)."""
    conn = get_connection(db_path)
    try:
        for key in ("auto_block_enabled", "auto_quarantine"):
            row = conn.execute(
                "SELECT value_json FROM settings WHERE key = ?", (key,)
            ).fetchone()
            if row is not None:
                return bool(json.loads(row["value_json"]))
        return True
    finally:
        conn.close()


def analyze_incident_events(
    source_ip: str,
    events: list[dict[str, Any]],
    status: str | None = None,
) -> dict[str, Any]:
    """Compute risk score, breakdown, IOCs, MITRE tags, and owner summary."""
    risk_score, risk_breakdown = evaluate_risk(events)
    iocs = extract_iocs(events)
    mitre_tags = extract_mitre_tags(risk_breakdown)
    owner_summary = build_owner_summary(source_ip, iocs, risk_breakdown, status)
    return {
        "risk_score": risk_score,
        "risk_breakdown": risk_breakdown,
        "mitre_tags": mitre_tags,
        "iocs": iocs,
        "owner_summary": owner_summary,
    }


def _row_to_event_dict(row: Any) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "timestamp": row["timestamp"],
        "source_ip": row["source_ip"],
        "source_port": row["source_port"],
        "target_ip": row["target_ip"],
        "target_port": int(row["target_port"]),
        "protocol": row["protocol"],
        "honeypot_service": row["honeypot_service"],
        "event_type": row["event_type"],
        "severity": row["severity"],
        "details": json.loads(row["details_json"] or "{}"),
        "incident_id": row["incident_id"],
    }


def process_event(
    event: HoneypotEventIn,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist an inbound honeypot event, correlate window, score, and apply policy."""
    now_iso = utc_now_iso()
    event_ts = normalize_utc_iso(event.timestamp)
    event_dt = _parse_utc_dt(event_ts)
    window_start_iso = (
        event_dt - timedelta(seconds=CORRELATION_WINDOW_SECONDS)
    ).isoformat().replace("+00:00", "Z")
    zone = "lan" if event.source_ip.startswith("10.10.10.") else "external"

    conn = get_connection(db_path)
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO devices (ip_address, zone, status, first_seen, last_seen)
                VALUES (?, ?, 'active', ?, ?)
                ON CONFLICT(ip_address) DO UPDATE SET
                    last_seen = excluded.last_seen
                """,
                (event.source_ip, zone, event_ts, event_ts),
            )

            cursor = conn.execute(
                """
                INSERT INTO events (
                    timestamp, source_ip, source_port, target_ip, target_port,
                    protocol, honeypot_service, event_type, severity, details_json,
                    incident_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    event_ts,
                    event.source_ip,
                    event.source_port,
                    event.target_ip,
                    event.target_port,
                    event.protocol,
                    event.honeypot_service,
                    event.event_type,
                    event.severity,
                    canonical_json(event.details),
                ),
            )
            event_id = int(cursor.lastrowid)

            window_rows = conn.execute(
                """
                SELECT * FROM events
                WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?
                ORDER BY timestamp ASC, id ASC
                """,
                (event.source_ip, window_start_iso, event_ts),
            ).fetchall()
            correlated_events = [_row_to_event_dict(r) for r in window_rows]

            open_incident = conn.execute(
                """
                SELECT * FROM incidents
                WHERE source_ip = ?
                  AND status IN ('pending_approval', 'auto_quarantined', 'quarantined')
                ORDER BY id DESC
                LIMIT 1
                """,
                (event.source_ip,),
            ).fetchone()

        risk_score, risk_breakdown = evaluate_risk(correlated_events)
        iocs = extract_iocs(correlated_events)
        mitre_tags = extract_mitre_tags(risk_breakdown)
        auto_block = get_auto_block_enabled(db_path)

        append_audit(
            actor=event.honeypot_service,
            action="event_received",
            payload={
                "event_id": event_id,
                "source_ip": event.source_ip,
                "event_type": event.event_type,
                "risk_score": risk_score,
            },
            db_path=db_path,
        )

        incident_payload: dict[str, Any] | None = None
        quarantine_result: dict[str, Any] | None = None

        if risk_score >= 40 or open_incident is not None:
            if open_incident is not None and open_incident["status"] in (
                "auto_quarantined",
                "quarantined",
            ):
                target_status = open_incident["status"]
            elif risk_score >= 70 and auto_block:
                target_status = "auto_quarantined"
            else:
                target_status = "pending_approval"

            severity = (
                "critical"
                if risk_score >= 80
                else ("high" if risk_score >= 70 else "medium")
            )
            owner_summary = build_owner_summary(
                event.source_ip, iocs, risk_breakdown, target_status
            )

            if target_status == "auto_quarantined":
                try:
                    quarantine_result = quarantine_ip(
                        event.source_ip,
                        reason=owner_summary,
                    )
                except ValueError as exc:
                    logger.warning(
                        "Cannot auto-quarantine %s (%s); falling back to pending_approval",
                        event.source_ip,
                        exc,
                    )
                    target_status = "pending_approval"
                    owner_summary = build_owner_summary(
                        event.source_ip, iocs, risk_breakdown, target_status
                    )

            conn2 = get_connection(db_path)
            try:
                with conn2:
                    if open_incident is None:
                        first_seen = correlated_events[0]["timestamp"]
                        decided_by = "system" if target_status == "auto_quarantined" else None
                        decided_at = now_iso if target_status == "auto_quarantined" else None
                        inc_cursor = conn2.execute(
                            """
                            INSERT INTO incidents (
                                source_ip, status, severity, reason, event_count,
                                first_seen, last_seen, decided_by, decided_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                event.source_ip,
                                target_status,
                                severity,
                                owner_summary,
                                len(correlated_events),
                                first_seen,
                                event_ts,
                                decided_by,
                                decided_at,
                            ),
                        )
                        incident_id = int(inc_cursor.lastrowid)
                    else:
                        incident_id = int(open_incident["id"])
                        decided_by = (
                            open_incident["decided_by"]
                            or ("system" if target_status == "auto_quarantined" else None)
                        )
                        decided_at = (
                            open_incident["decided_at"]
                            or (now_iso if target_status == "auto_quarantined" else None)
                        )
                        conn2.execute(
                            """
                            UPDATE incidents
                            SET status = ?, severity = ?, reason = ?,
                                event_count = ?, last_seen = ?,
                                decided_by = ?, decided_at = ?
                            WHERE id = ?
                            """,
                            (
                                target_status,
                                severity,
                                owner_summary,
                                len(correlated_events),
                                event_ts,
                                decided_by,
                                decided_at,
                                incident_id,
                            ),
                        )

                    window_ids = [ev["id"] for ev in correlated_events]
                    placeholders = ",".join("?" for _ in window_ids)
                    conn2.execute(
                        f"""
                        UPDATE events
                        SET incident_id = ?
                        WHERE id IN ({placeholders}) AND incident_id IS NULL
                        """,
                        [incident_id, *window_ids],
                    )

                    if quarantine_result is not None and quarantine_result["action"] == "quarantined":
                        handle_str = (
                            str(quarantine_result["handle"])
                            if quarantine_result.get("handle") is not None
                            else None
                        )
                        conn2.execute(
                            """
                            INSERT INTO quarantines (
                                incident_id, ip_address, status, rule_handle,
                                reason, created_at, created_by
                            )
                            VALUES (?, ?, 'auto_quarantined', ?, ?, ?, 'system')
                            """,
                            (
                                incident_id,
                                event.source_ip,
                                handle_str,
                                owner_summary,
                                now_iso,
                            ),
                        )
                        conn2.execute(
                            "UPDATE devices SET status = 'quarantined' WHERE ip_address = ?",
                            (event.source_ip,),
                        )

                    inc_row = conn2.execute(
                        "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                    ).fetchone()
                    incident_payload = {
                        "id": int(inc_row["id"]),
                        "source_ip": inc_row["source_ip"],
                        "status": inc_row["status"],
                        "severity": inc_row["severity"],
                        "reason": inc_row["reason"],
                        "event_count": int(inc_row["event_count"]),
                        "first_seen": inc_row["first_seen"],
                        "last_seen": inc_row["last_seen"],
                        "decided_by": inc_row["decided_by"],
                        "decided_at": inc_row["decided_at"],
                        "risk_score": risk_score,
                        "risk_breakdown": risk_breakdown,
                        "mitre_tags": mitre_tags,
                        "iocs": iocs,
                        "owner_summary": owner_summary,
                    }
            finally:
                conn2.close()

            if quarantine_result is not None and quarantine_result["action"] == "quarantined":
                append_audit(
                    actor="engine",
                    action="auto_quarantined",
                    payload={
                        "incident_id": incident_payload["id"],
                        "ip": event.source_ip,
                        "risk_score": risk_score,
                        "handle": quarantine_result.get("handle"),
                        "mitre_ids": [t["id"] for t in mitre_tags],
                    },
                    db_path=db_path,
                )

        return {
            "event_id": event_id,
            "source_ip": event.source_ip,
            "risk_score": risk_score,
            "risk_breakdown": risk_breakdown,
            "mitre_tags": mitre_tags,
            "iocs": iocs,
            "incident": incident_payload,
            "quarantine": quarantine_result,
        }
    finally:
        conn.close()
