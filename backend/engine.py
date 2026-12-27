"""Sliding-window event correlation, explainable scoring, and containment policy."""

from __future__ import annotations

import json
import logging
import re
import shlex
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from backend.containment import PROTECTED_SERVER_IP, get_active_rules, quarantine_ip
from backend.db import append_audit, canonical_json, get_connection
from backend.devices import lookup_mac_address, resolve_friendly_name
from backend.models import HoneypotEventIn, normalize_utc_iso, utc_now_iso

logger = logging.getLogger("hmg.engine")

CORRELATION_WINDOW_SECONDS = 300
MAX_WINDOW_EVENTS = 100
INGEST_RATE_LIMIT_PER_SOURCE = 60
INGEST_RATE_LIMIT_WINDOW_SECONDS = 60.0

_SOURCE_LOCKS_GUARD = threading.Lock()
_SOURCE_LOCKS: dict[str, threading.Lock] = {}

_INGEST_LOCK = threading.Lock()
_INGEST_TIMESTAMPS: dict[tuple[str, str, str], list[float]] = {}
_DROPPED_EVENTS_COUNT = 0


def source_lock(source_ip: str) -> threading.Lock:
    """Return a per-source-IP mutex to serialize correlation and state transitions."""
    with _SOURCE_LOCKS_GUARD:
        lock = _SOURCE_LOCKS.get(source_ip)
        if lock is None:
            lock = threading.Lock()
            _SOURCE_LOCKS[source_ip] = lock
        return lock


_get_source_lock = source_lock


def reset_ingest_rate_limiter() -> None:
    """Clear per-bucket ingestion rate-limit state and dropped counter."""
    global _DROPPED_EVENTS_COUNT
    with _INGEST_LOCK:
        _INGEST_TIMESTAMPS.clear()
        _DROPPED_EVENTS_COUNT = 0


def get_dropped_events_count() -> int:
    """Return total events dropped by ingestion rate limiting."""
    with _INGEST_LOCK:
        return _DROPPED_EVENTS_COUNT


def check_ingest_rate_limit(
    source_ip: str,
    honeypot_service: str = "",
    event_type: str = "",
) -> bool:
    """Return True if ``(source_ip, honeypot_service, event_type)`` may ingest an event."""
    global _DROPPED_EVENTS_COUNT
    key = (source_ip, honeypot_service, event_type)
    now = time.monotonic()
    cutoff = now - INGEST_RATE_LIMIT_WINDOW_SECONDS
    with _INGEST_LOCK:
        if len(_INGEST_TIMESTAMPS) > 1000:
            stale_keys = [
                bucket
                for bucket, stamps in _INGEST_TIMESTAMPS.items()
                if not any(ts > cutoff for ts in stamps)
            ]
            for bucket in stale_keys:
                del _INGEST_TIMESTAMPS[bucket]
        recent = [ts for ts in _INGEST_TIMESTAMPS.get(key, []) if ts > cutoff]
        if len(recent) >= INGEST_RATE_LIMIT_PER_SOURCE:
            _INGEST_TIMESTAMPS[key] = recent
            _DROPPED_EVENTS_COUNT += 1
            return False
        recent.append(now)
        _INGEST_TIMESTAMPS[key] = recent
        return True
HTTP_SENSITIVE_PATHS = frozenset(
    {"/admin", "/login", "/.env", "/backup.sql", "/api/patients"}
)
SSH_RECON_PREFIXES = (
    "cat /etc/passwd",
    "cat /etc/shadow",
    "wget",
    "curl",
    "uname",
    "ps aux",
    "ifconfig",
    "ip a",
    "nc",
    "ssh",
    "id",
)
SSH_RECON_BINARIES = frozenset(
    {"wget", "curl", "uname", "ifconfig", "nc", "ncat", "netcat", "ssh", "id"}
)
REDIS_DESTRUCTIVE_VERBS = frozenset(
    {"CONFIG SET", "SLAVEOF", "REPLICAOF", "FLUSHALL", "FLUSHDB"}
)

SHELL_SEP_RE = re.compile(r"(?:&&|\|\||;|\|)")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def classify_risk_tier(score: int) -> str:
    """Map numeric risk score (0-100) to the 3-tier policy."""
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "noise"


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


def _event_protocol_family(event: dict[str, Any]) -> str | None:
    service = str(event.get("honeypot_service", "")).lower()
    etype = str(event.get("event_type", "")).lower()
    if etype in ("connect_only", "redis_http_probe"):
        return None
    if service == "http_decoy" or etype.startswith("http_"):
        return "http"
    if service == "ssh_decoy" or etype.startswith("ssh_"):
        return "ssh"
    if service == "smb_decoy" or etype.startswith("smb_"):
        return "smb"
    if service == "redis_decoy" or etype.startswith("redis_"):
        return "redis"
    return None


def _is_http_event(event: dict[str, Any]) -> bool:
    return _event_protocol_family(event) == "http"


def _has_smb_shares(event: dict[str, Any]) -> bool:
    if _event_protocol_family(event) != "smb":
        return False
    shares = (event.get("details") or {}).get("shares")
    return isinstance(shares, list) and any(
        isinstance(share, str) and share.strip() for share in shares
    )


def _is_destructive_redis_event(event: dict[str, Any]) -> bool:
    if str(event.get("event_type", "")).lower() == "redis_destructive":
        return True
    details = event.get("details") or {}
    raw_cmd = " ".join(str(details.get("command", "")).upper().split())
    if not raw_cmd:
        return False
    subcmd = str(details.get("subcommand", "")).upper().strip()
    if raw_cmd in REDIS_DESTRUCTIVE_VERBS:
        return True
    if raw_cmd == "CONFIG" and subcmd == "SET":
        return True
    return any(raw_cmd.startswith(f"{verb} ") for verb in REDIS_DESTRUCTIVE_VERBS)


def _split_shell_segments(command: str) -> list[list[str]]:
    segments: list[list[str]] = []
    for raw_seg in SHELL_SEP_RE.split(command):
        seg = raw_seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        while tokens and ENV_ASSIGN_RE.match(tokens[0]):
            tokens = tokens[1:]
        if tokens:
            segments.append(tokens)
    return segments


def _segment_basename(token: str) -> str:
    return PurePosixPath(token.strip()).name.lower()


def _is_ssh_recon_command(command: str) -> bool:
    if not command or not command.strip():
        return False
    for tokens in _split_shell_segments(command):
        base = _segment_basename(tokens[0])
        args = [tok.lower() for tok in tokens[1:]]
        if base in SSH_RECON_BINARIES:
            return True
        if base == "cat" and any(
            "/etc/passwd" in arg or "/etc/shadow" in arg for arg in args
        ):
            return True
        if base == "ps" and any(
            arg in ("aux", "-aux", "ef", "-ef") for arg in args
        ):
            return True
        if base == "ip" and args and args[0] in ("a", "addr", "address"):
            return True
    return False


def _ssh_command_mitre(commands: list[str]) -> tuple[str, str, str]:
    """Return ATT&CK v20.1 (technique_id, technique_name, tactic) for SSH commands."""
    for cmd in commands:
        for tokens in _split_shell_segments(cmd):
            base = _segment_basename(tokens[0])
            if base in ("wget", "curl"):
                return ("T1105", "Ingress Tool Transfer", "Command and Control")
    for cmd in commands:
        for tokens in _split_shell_segments(cmd):
            base = _segment_basename(tokens[0])
            args = [tok.lower() for tok in tokens[1:]]
            if base == "cat" and any(
                "/etc/passwd" in arg or "/etc/shadow" in arg for arg in args
            ):
                return ("T1087", "Account Discovery", "Discovery")
    return ("T1059", "Command and Scripting Interpreter", "Execution")


def evaluate_risk(events: list[dict[str, Any]]) -> tuple[int, list[dict[str, Any]]]:
    """Evaluate explainable ATT&CK v20.1 rule-based risk score (0-100)."""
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
                "mitre_id": "T1190",
                "mitre_name": "Exploit Public-Facing Application",
                "mitre_tactic": "Initial Access",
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
                "mitre_tactic": "Reconnaissance",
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
                "mitre_tactic": "Credential Access",
            }
        )

    recon_commands = [
        str((ev.get("details") or {}).get("command", ""))
        for ev in events
        if ev.get("event_type") == "ssh_command"
        and _is_ssh_recon_command(str((ev.get("details") or {}).get("command", "")))
    ]
    if recon_commands:
        mitre_id, mitre_name, mitre_tactic = _ssh_command_mitre(recon_commands)
        triggered.append(
            {
                "rule_id": "ssh_post_login_recon",
                "points": 45,
                "reason": "Executed post-login SSH discovery or payload download command",
                "mitre_id": mitre_id,
                "mitre_name": mitre_name,
                "mitre_tactic": mitre_tactic,
            }
        )

    smb_hit = any(_has_smb_shares(ev) for ev in events)
    if smb_hit:
        triggered.append(
            {
                "rule_id": "smb_share_probe",
                "points": 30,
                "reason": "Probed SMB network file shares",
                "mitre_id": "T1021.002",
                "mitre_name": "SMB/Windows Admin Shares",
                "mitre_tactic": "Lateral Movement",
            }
        )

    redis_events = [
        ev
        for ev in events
        if ev.get("event_type") not in ("connect_only", "redis_http_probe")
        and (
            ev.get("event_type") in ("redis_probe", "redis_destructive")
            or str(ev.get("honeypot_service", "")).lower() == "redis_decoy"
        )
    ]
    if redis_events:
        has_redis_destructive = any(
            _is_destructive_redis_event(ev) for ev in redis_events
        )
        has_redis_auth = any(
            str((ev.get("details") or {}).get("command", "")).upper() == "AUTH"
            or (ev.get("details") or {}).get("password_redacted") is True
            for ev in redis_events
        )
        if has_redis_destructive:
            triggered.append(
                {
                    "rule_id": "redis_destructive_command",
                    "points": 70,
                    "reason": "Issued destructive or replication-tampering Redis command",
                    "mitre_id": "T1485",
                    "mitre_name": "Data Destruction",
                    "mitre_tactic": "Impact",
                }
            )
        if has_redis_auth:
            triggered.append(
                {
                    "rule_id": "redis_probe",
                    "points": 30,
                    "reason": "Attempted Redis authentication against deception cache",
                    "mitre_id": "T1110",
                    "mitre_name": "Brute Force",
                    "mitre_tactic": "Credential Access",
                }
            )
        elif not has_redis_destructive:
            triggered.append(
                {
                    "rule_id": "redis_probe",
                    "points": 25,
                    "reason": "Probed Redis cache service",
                    "mitre_id": "T1046",
                    "mitre_name": "Network Service Discovery",
                    "mitre_tactic": "Discovery",
                }
            )

    distinct_protocols = sorted(
        {
            proto
            for ev in events
            if (proto := _event_protocol_family(ev)) is not None
            and (proto != "smb" or _has_smb_shares(ev))
        }
    )
    if len(distinct_protocols) >= 2:
        proto_label = " + ".join(p.upper() for p in distinct_protocols)
        triggered.append(
            {
                "rule_id": "multi_protocol_lateral_movement",
                "points": 20,
                "reason": f"Lateral-movement activity correlated across {proto_label}",
                "mitre_id": "T1021",
                "mitre_name": "Remote Services",
                "mitre_tactic": "Lateral Movement",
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

        extracted_strings = details.get("extracted_strings")
        if isinstance(extracted_strings, list):
            for raw_str in extracted_strings:
                if isinstance(raw_str, str):
                    for found_ip in IPV4_RE.findall(raw_str):
                        _append_unique(iocs["ips"], found_ip)

    return iocs


def extract_mitre_tags(triggered_rules: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Build unique ATT&CK v20.1 tags from triggered scoring rules."""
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
                    "tactic": str(rule.get("mitre_tactic", "")),
                }
            )
    return tags


def build_owner_summary(
    source_ip: str,
    iocs: dict[str, list[str]],
    triggered_rules: list[dict[str, Any]],
    status: str | None,
    risk_tier: str | None = None,
    blocking_failed: bool = False,
) -> str:
    """Create a 1-2 sentence jargon-free summary using friendly device names."""
    device_name = resolve_friendly_name(source_ip)
    protected_name = resolve_friendly_name(PROTECTED_SERVER_IP)
    rule_ids = {r["rule_id"] for r in triggered_rules}
    behaviors: list[str] = []

    if "http_sensitive_path" in rule_ids or "http_multiple_probes" in rule_ids:
        behaviors.append("tried to open restricted clinic portal pages")

    if "ssh_login_attempt" in rule_ids or "ssh_post_login_recon" in rule_ids:
        if iocs["commands"]:
            behaviors.append("tried to take remote control and run commands")
        else:
            behaviors.append("tried to sign in to remote control access")

    if "smb_share_probe" in rule_ids:
        behaviors.append("searched for shared billing folders")

    if "redis_destructive_command" in rule_ids:
        behaviors.append("tried to alter or wipe the internal cache service")
    elif "redis_probe" in rule_ids:
        behaviors.append("probed the internal cache service")

    if not behaviors:
        behaviors.append("sent unusual traffic to a clinic trap")

    if len(behaviors) == 1:
        activity_phrase = behaviors[0]
    elif len(behaviors) == 2:
        activity_phrase = f"{behaviors[0]} and {behaviors[1]}"
    else:
        activity_phrase = ", ".join(behaviors[:-1]) + f", and {behaviors[-1]}"

    first_sentence = f"{device_name} {activity_phrase}."

    if blocking_failed:
        second_sentence = (
            f"Blocking failed because the firewall command returned an error. "
            f"Please check the gateway and try Block again before it can reach {protected_name}."
        )
    elif status == "auto_quarantined":
        second_sentence = (
            f"HMG automatically stopped it from reaching {protected_name}. "
            "Use Undo if this activity was expected."
        )
    elif status == "quarantined":
        second_sentence = (
            f"Staff blocked it from reaching {protected_name}."
        )
    elif status == "released":
        second_sentence = f"Access to {protected_name} has been restored."
    elif status == "dismissed":
        second_sentence = "This alert was reviewed and dismissed."
    elif risk_tier == "noise":
        second_sentence = (
            "Low-risk activity logged for technical review only."
        )
    elif status == "pending_approval":
        second_sentence = (
            f"Please review and choose Block or Dismiss before it can reach {protected_name}."
        )
    else:
        second_sentence = "Activity is currently being monitored at low risk."

    return f"{first_sentence} {second_sentence}"


def get_enforced_ips() -> set[str] | None:
    """Return enforced IPv4 addresses in nftables, or ``None`` if kernel query fails."""
    try:
        return {
            str(rule["ip"])
            for rule in get_active_rules()
            if rule.get("ip")
        }
    except (subprocess.CalledProcessError, FileNotFoundError, PermissionError) as exc:
        logger.warning("Failed to query live nftables enforcement state: %s", exc)
        return None
    except Exception as exc:
        logger.warning("Failed to query live nftables enforcement state: %s", exc)
        return None


def build_replay_steps(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compute per-step cumulative risk score and triggered MITRE ATT&CK tags."""
    steps: list[dict[str, Any]] = []
    for idx, ev in enumerate(events):
        prefix = events[: idx + 1]
        cum_score, triggered = evaluate_risk(prefix)
        steps.append(
            {
                "step": idx + 1,
                "event_id": ev.get("id"),
                "timestamp": ev.get("timestamp"),
                "cumulative_score": cum_score,
                "risk_tier": classify_risk_tier(cum_score),
                "triggered_rules": [r["rule_id"] for r in triggered],
                "mitre_tags": extract_mitre_tags(triggered),
            }
        )
    return steps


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
    include_replay_steps: bool = True,
) -> dict[str, Any]:
    """Compute risk score, tier, breakdown, IOCs, MITRE tags, and owner summary."""
    risk_score, risk_breakdown = evaluate_risk(events)
    risk_tier = classify_risk_tier(risk_score)
    iocs = extract_iocs(events)
    mitre_tags = extract_mitre_tags(risk_breakdown)
    friendly_name = resolve_friendly_name(source_ip)
    owner_summary = build_owner_summary(
        source_ip, iocs, risk_breakdown, status, risk_tier=risk_tier
    )
    result: dict[str, Any] = {
        "friendly_name": friendly_name,
        "risk_score": risk_score,
        "risk_tier": risk_tier,
        "risk_breakdown": risk_breakdown,
        "mitre_tags": mitre_tags,
        "iocs": iocs,
        "owner_summary": owner_summary,
    }
    if include_replay_steps:
        result["replay_steps"] = build_replay_steps(events)
    return result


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
    with _get_source_lock(event.source_ip):
        return _process_event_locked(event, db_path=db_path)


def _process_event_locked(
    event: HoneypotEventIn,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    now_iso = utc_now_iso()
    event_ts = normalize_utc_iso(event.timestamp)
    event_dt = _parse_utc_dt(event_ts)
    window_start_iso = (
        event_dt - timedelta(seconds=CORRELATION_WINDOW_SECONDS)
    ).isoformat().replace("+00:00", "Z")
    zone = "lan" if event.source_ip.startswith("10.10.10.") else "external"
    mac_address = lookup_mac_address(event.source_ip)
    friendly_name = resolve_friendly_name(event.source_ip)

    normalized_event_type = event.event_type
    if (
        event.honeypot_service.lower() == "redis_decoy"
        or event.event_type.lower() == "redis_probe"
    ) and _is_destructive_redis_event({"details": event.details}):
        normalized_event_type = "redis_destructive"

    conn = get_connection(db_path)
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO devices (ip_address, mac_address, zone, status, first_seen, last_seen)
                VALUES (?, ?, ?, 'active', ?, ?)
                ON CONFLICT(ip_address) DO UPDATE SET
                    mac_address = COALESCE(excluded.mac_address, devices.mac_address),
                    last_seen = excluded.last_seen
                """,
                (event.source_ip, mac_address, zone, event_ts, event_ts),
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
                    normalized_event_type,
                    event.severity,
                    canonical_json(event.details),
                ),
            )
            event_id = int(cursor.lastrowid)

            window_rows = conn.execute(
                """
                WITH scoped AS (
                    SELECT
                        e.id, e.timestamp, e.source_ip, e.source_port, e.target_ip,
                        e.target_port, e.protocol, e.honeypot_service, e.event_type,
                        e.severity, e.details_json, e.incident_id,
                        ROW_NUMBER() OVER (
                            PARTITION BY e.honeypot_service, e.event_type
                            ORDER BY e.timestamp ASC, e.id ASC
                        ) AS rn_asc,
                        ROW_NUMBER() OVER (
                            PARTITION BY e.honeypot_service, e.event_type
                            ORDER BY e.timestamp DESC, e.id DESC
                        ) AS rn_desc
                    FROM events e
                    LEFT JOIN incidents i ON e.incident_id = i.id
                    WHERE e.source_ip = ?
                      AND e.timestamp >= ?
                      AND e.timestamp <= ?
                      AND (e.incident_id IS NULL OR i.status NOT IN ('released', 'dismissed'))
                )
                SELECT
                    id, timestamp, source_ip, source_port, target_ip, target_port,
                    protocol, honeypot_service, event_type, severity, details_json,
                    incident_id
                FROM (
                    SELECT * FROM scoped
                    ORDER BY
                        CASE WHEN rn_asc = 1 OR rn_desc = 1 THEN 0 ELSE 1 END ASC,
                        timestamp DESC,
                        id DESC
                    LIMIT ?
                )
                ORDER BY timestamp ASC, id ASC
                """,
                (event.source_ip, window_start_iso, event_ts, MAX_WINDOW_EVENTS),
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
    finally:
        conn.close()

    risk_score, risk_breakdown = evaluate_risk(correlated_events)
    risk_tier = classify_risk_tier(risk_score)
    iocs = extract_iocs(correlated_events)
    mitre_tags = extract_mitre_tags(risk_breakdown)
    auto_block = get_auto_block_enabled(db_path)

    append_audit(
        actor=f"sensor:{event.honeypot_service}",
        action="event_received",
        payload={
            "event_id": event_id,
            "source_ip": event.source_ip,
            "event_type": event.event_type,
            "risk_score": risk_score,
            "risk_tier": risk_tier,
        },
        db_path=db_path,
    )

    incident_payload: dict[str, Any] | None = None
    quarantine_result: dict[str, Any] | None = None
    blocking_failed = False

    enforced_before = get_enforced_ips()
    is_currently_enforced = (
        event.source_ip in enforced_before
        if enforced_before is not None
        else False
    )
    existing_is_quarantined = (
        open_incident is not None
        and open_incident["status"] in ("auto_quarantined", "quarantined")
    )
    should_attempt_quarantine = False

    # 3-tier policy: noise (0-39) is logged as an incident for Detective View,
    # filtered out when GET /api/incidents?view=owner is requested.
    # Never downgrade an actively enforced block back to pending_approval.
    if is_currently_enforced:
        target_status = (
            open_incident["status"]
            if existing_is_quarantined
            else "auto_quarantined"
        )
    elif risk_tier == "high" and auto_block:
        target_status = "auto_quarantined"
        should_attempt_quarantine = True
    elif existing_is_quarantined:
        target_status = open_incident["status"]
    else:
        target_status = "pending_approval"

    if risk_tier == "high":
        severity = "critical" if risk_score >= 80 else "high"
    elif risk_tier == "medium":
        severity = "medium"
    else:
        severity = "low"

    owner_summary = build_owner_summary(
        event.source_ip, iocs, risk_breakdown, target_status, risk_tier=risk_tier
    )

    if should_attempt_quarantine:
        try:
            quarantine_result = quarantine_ip(
                event.source_ip,
                reason=owner_summary,
            )
        except (
            ValueError,
            subprocess.CalledProcessError,
            FileNotFoundError,
            PermissionError,
        ) as exc:
            logger.warning(
                "Cannot auto-quarantine %s (%s); falling back to pending_approval",
                event.source_ip,
                exc,
            )
            blocking_failed = not isinstance(exc, ValueError)
            if is_currently_enforced or existing_is_quarantined:
                target_status = (
                    open_incident["status"]
                    if existing_is_quarantined
                    else "auto_quarantined"
                )
            else:
                target_status = "pending_approval"
            owner_summary = build_owner_summary(
                event.source_ip,
                iocs,
                risk_breakdown,
                target_status,
                risk_tier=risk_tier,
                blocking_failed=blocking_failed,
            )
            append_audit(
                actor="system:auto-block",
                action="auto_quarantine_failed",
                payload={
                    "ip": event.source_ip,
                    "friendly_name": friendly_name,
                    "risk_score": risk_score,
                    "risk_tier": risk_tier,
                    "error": str(exc),
                },
                db_path=db_path,
            )

    conn2 = get_connection(db_path)
    try:
        conn2.isolation_level = None
        conn2.execute("BEGIN IMMEDIATE;")
        try:
            # Re-check inside write transaction so concurrent manual_quarantine
            # never triggers a duplicate open incident or status downgrade.
            latest_open = conn2.execute(
                """
                SELECT * FROM incidents
                WHERE source_ip = ?
                  AND status IN ('pending_approval', 'auto_quarantined', 'quarantined')
                ORDER BY id DESC
                LIMIT 1
                """,
                (event.source_ip,),
            ).fetchone()
            open_incident = latest_open
            if open_incident is not None:
                if (
                    open_incident["status"] in ("auto_quarantined", "quarantined")
                    and target_status == "pending_approval"
                ):
                    target_status = open_incident["status"]
                    owner_summary = build_owner_summary(
                        event.source_ip,
                        iocs,
                        risk_breakdown,
                        target_status,
                        risk_tier=risk_tier,
                    )

            if open_incident is None:
                first_seen = correlated_events[0]["timestamp"]
                decided_by = (
                    "system:auto-block"
                    if target_status == "auto_quarantined"
                    else None
                )
                decided_at = (
                    now_iso if target_status == "auto_quarantined" else None
                )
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
                    or (
                        "system:auto-block"
                        if target_status == "auto_quarantined"
                        else None
                    )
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

            if (
                quarantine_result is not None
                and quarantine_result["action"] == "quarantined"
            ):
                conn2.execute(
                    """
                    INSERT INTO quarantines (
                        incident_id, ip_address, status, rule_handle,
                        reason, created_at, created_by
                    )
                    VALUES (?, ?, 'auto_quarantined', ?, ?, ?, 'system:auto-block')
                    """,
                    (
                        incident_id,
                        event.source_ip,
                        f"{quarantine_result.get('set', 'quarantined_ips')}:{event.source_ip}",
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
            conn2.execute("COMMIT;")
        except Exception:
            conn2.execute("ROLLBACK;")
            raise

        enforced_after = get_enforced_ips()
        enforced_now: bool | None = (
            event.source_ip in enforced_after
            if enforced_after is not None
            else None
        )
        incident_payload = {
            "id": int(inc_row["id"]),
            "source_ip": inc_row["source_ip"],
            "friendly_name": friendly_name,
            "status": inc_row["status"],
            "enforced": enforced_now,
            "blocking_failed": blocking_failed,
            "severity": inc_row["severity"],
            "reason": owner_summary,
            "event_count": int(inc_row["event_count"]),
            "first_seen": inc_row["first_seen"],
            "last_seen": inc_row["last_seen"],
            "decided_by": inc_row["decided_by"],
            "decided_at": inc_row["decided_at"],
            "risk_score": risk_score,
            "risk_tier": risk_tier,
            "risk_breakdown": risk_breakdown,
            "mitre_tags": mitre_tags,
            "iocs": iocs,
            "owner_summary": owner_summary,
            "replay_steps": build_replay_steps(correlated_events),
        }
    finally:
        conn2.close()

    if (
        quarantine_result is not None
        and quarantine_result["action"] == "quarantined"
    ):
        append_audit(
            actor="system:auto-block",
            action="auto_quarantined",
            payload={
                "incident_id": incident_payload["id"],
                "ip": event.source_ip,
                "friendly_name": friendly_name,
                "risk_score": risk_score,
                "risk_tier": risk_tier,
                "timeout_seconds": quarantine_result.get("timeout_seconds"),
                "mitre_ids": [t["id"] for t in mitre_tags],
            },
            db_path=db_path,
        )

    return {
        "event_id": event_id,
        "source_ip": event.source_ip,
        "friendly_name": friendly_name,
        "risk_score": risk_score,
        "risk_tier": risk_tier,
        "risk_breakdown": risk_breakdown,
        "mitre_tags": mitre_tags,
        "iocs": iocs,
        "incident": incident_payload,
        "quarantine": quarantine_result,
    }
