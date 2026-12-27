"""FastAPI backend, REST API, RBAC auth, and WebSocket live stream for HMG 3.0."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import subprocess
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.alerts import get_alerts_configured, schedule_incident_alert
from backend.auth import (
    AuthUser,
    authenticate_credentials,
    create_token,
    get_current_user,
    get_token_ttl_seconds,
    is_auth_disabled,
    is_dev_defaults_allowed,
    require_analyst,
    require_operator,
    validate_security_config,
    verify_ingest_key,
)
from backend.containment import (
    NFT_SET_NAME,
    NFT_TABLE_FAMILY,
    NFT_TABLE_NAME,
    list_table_ruleset,
    parse_nft_set_elements,
    quarantine_ip,
    release_ip,
)
from backend.db import (
    append_audit,
    canonical_json,
    get_connection,
    init_db,
    verify_audit_chain,
)
from backend.devices import resolve_friendly_name
from backend.engine import (
    _is_destructive_redis_event,
    analyze_incident_events,
    check_ingest_rate_limit,
    get_auto_block_enabled,
    get_dropped_events_count,
    get_enforced_ips,
    process_event,
    source_lock,
)
from backend.exports import (
    build_blocklist,
    build_owner_brief_html,
    build_stix_bundle,
)
from backend.models import HoneypotEventIn, utc_now_iso

logger = logging.getLogger("hmg.api")


class ConnectionManager:
    """Manages active WebSocket clients and delivers role-scoped payloads."""

    def __init__(self) -> None:
        self.active_connections: list[tuple[WebSocket, str]] = []

    async def connect(self, websocket: WebSocket, role: str = "analyst") -> None:
        await websocket.accept()
        self.active_connections.append((websocket, role))

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections = [
            (conn, role) for conn, role in self.active_connections if conn is not websocket
        ]

    async def broadcast(
        self,
        event_type: str,
        data: dict[str, Any],
        owner_data: dict[str, Any] | None = None,
    ) -> None:
        ts = utc_now_iso()
        analyst_message = {
            "type": event_type,
            "timestamp": ts,
            "data": data,
        }
        owner_message = {
            "type": event_type,
            "timestamp": ts,
            "data": owner_data if owner_data is not None else data,
        }
        stale: list[WebSocket] = []
        for connection, role in list(self.active_connections):
            try:
                await connection.send_json(
                    owner_message if role == "owner" else analyst_message
                )
            except Exception:
                stale.append(connection)
        for connection in stale:
            self.disconnect(connection)


ws_manager = ConnectionManager()


class LoginRequest(BaseModel):
    """Login payload supporting either owner PIN or analyst username/password."""

    pin: str | None = None
    username: str | None = None
    password: str | None = None


class AutoBlockToggleRequest(BaseModel):
    """Optional payload for toggling or explicitly setting auto_block_enabled."""

    enabled: bool | None = None
    auto_block_enabled: bool | None = None


class ProtectionUpdateRequest(BaseModel):
    """Payload for toggling automatic blocking via /api/protection."""

    auto_block: bool | None = None
    auto_block_enabled: bool | None = None
    pin: str | None = None


HEALTH_AUDIT_CACHE_TTL_SECONDS = 60.0
_HEALTH_AUDIT_CACHE: dict[str, Any] = {"valid": None, "checked_at": 0.0}


def reset_health_audit_cache() -> None:
    """Reset cached audit validity used by /api/health (intended for tests)."""
    _HEALTH_AUDIT_CACHE["valid"] = None
    _HEALTH_AUDIT_CACHE["checked_at"] = 0.0


def _refresh_health_audit_cache() -> bool:
    result = verify_audit_chain()
    is_valid = bool(result.get("valid"))
    _HEALTH_AUDIT_CACHE["valid"] = is_valid
    _HEALTH_AUDIT_CACHE["checked_at"] = time.monotonic()
    return is_valid


def _get_cached_audit_valid() -> bool:
    now = time.monotonic()
    if (
        _HEALTH_AUDIT_CACHE["valid"] is None
        or (now - float(_HEALTH_AUDIT_CACHE["checked_at"]))
        >= HEALTH_AUDIT_CACHE_TTL_SECONDS
    ):
        return _refresh_health_audit_cache()
    return bool(_HEALTH_AUDIT_CACHE["valid"])


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Refuse startup with default/missing secrets unless HMG_ALLOW_DEV_DEFAULTS=1.
    # For production, start uvicorn with --no-proxy-headers so request.client.host
    # cannot be spoofed via X-Forwarded-For.
    validate_security_config()
    init_db()
    reset_health_audit_cache()
    _refresh_health_audit_cache()
    yield


app = FastAPI(
    title="HMG 3.0 Gateway API",
    version="3.0.1",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

LOGIN_RATE_LIMIT_MAX_FAILURES = 5
GLOBAL_LOGIN_RATE_LIMIT_MAX_FAILURES = 20
LOGIN_RATE_LIMIT_WINDOW_SECONDS = 60.0
_FAILED_LOGIN_ATTEMPTS: dict[str, list[float]] = {}
_GLOBAL_FAILED_LOGIN_ATTEMPTS: list[float] = []

WS_DEFAULT_ALLOWED_ORIGINS = frozenset(
    {
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "https://localhost:5173",
        "https://127.0.0.1:5173",
        "https://localhost:8000",
        "https://127.0.0.1:8000",
    }
)


def _get_allowed_ws_origins() -> frozenset[str]:
    extra_raw = os.environ.get("HMG_ALLOWED_ORIGINS", "")
    extras = {o.strip().rstrip("/") for o in extra_raw.split(",") if o.strip()}
    return WS_DEFAULT_ALLOWED_ORIGINS | extras


def _is_allowed_ws_origin(origin: str | None) -> bool:
    if not origin:
        return True
    return origin.strip().rstrip("/") in _get_allowed_ws_origins()


WS_TICKET_TTL_SECONDS = 30.0
_WS_TICKETS: dict[str, tuple[str, str, float]] = {}


def _prune_ws_tickets(now: float) -> None:
    expired = [t for t, (_actor, _role, exp) in _WS_TICKETS.items() if exp <= now]
    for ticket in expired:
        _WS_TICKETS.pop(ticket, None)


def reset_ws_tickets() -> None:
    """Clear in-memory WebSocket tickets (intended for tests)."""
    _WS_TICKETS.clear()


def reset_login_rate_limiter() -> None:
    """Clear in-memory failed login timestamps (intended for tests)."""
    _FAILED_LOGIN_ATTEMPTS.clear()
    _GLOBAL_FAILED_LOGIN_ATTEMPTS.clear()


def _prune_login_attempts(client_ip: str, now: float) -> list[float]:
    cutoff = now - LOGIN_RATE_LIMIT_WINDOW_SECONDS
    recent = [ts for ts in _FAILED_LOGIN_ATTEMPTS.get(client_ip, []) if ts > cutoff]
    if recent:
        _FAILED_LOGIN_ATTEMPTS[client_ip] = recent
    else:
        _FAILED_LOGIN_ATTEMPTS.pop(client_ip, None)
    return recent


def _prune_global_login_attempts(now: float) -> list[float]:
    cutoff = now - LOGIN_RATE_LIMIT_WINDOW_SECONDS
    _GLOBAL_FAILED_LOGIN_ATTEMPTS[:] = [
        ts for ts in _GLOBAL_FAILED_LOGIN_ATTEMPTS if ts > cutoff
    ]
    return _GLOBAL_FAILED_LOGIN_ATTEMPTS


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Any) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


def _format_event_row(row: Any) -> dict[str, Any]:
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


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})


def _is_loopback_client(request: Request) -> bool:
    host = request.client.host if request.client else ""
    if host in LOOPBACK_HOSTS:
        return True
    # Starlette TestClient uses synthetic peer "testclient"; permit only under
    # explicit HMG_ALLOW_DEV_DEFAULTS=1 so production strictly enforces loopback.
    return host == "testclient" and is_dev_defaults_allowed()


def _set_auto_block_setting(new_value: bool, actor: str, action: str) -> None:
    now_iso = utc_now_iso()
    conn = get_connection()
    try:
        with conn:
            for key in ("auto_block_enabled", "auto_quarantine"):
                conn.execute(
                    """
                    INSERT INTO settings (key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value_json = excluded.value_json,
                        updated_at = excluded.updated_at
                    """,
                    (key, canonical_json(new_value), now_iso),
                )
    finally:
        conn.close()

    append_audit(
        actor=actor,
        action=action,
        payload={"auto_block": new_value, "auto_block_enabled": new_value},
    )


_ENFORCED_UNSET: Any = object()


def _build_owner_protocols(events: list[dict[str, Any]]) -> list[str]:
    """Return canonical decoy protocols that received data (excluding connect_only)."""
    seen: set[str] = set()
    for ev in events:
        etype = str(ev.get("event_type", "")).lower()
        if etype in ("connect_only", "redis_http_probe"):
            continue
        service = str(ev.get("honeypot_service", "")).lower()
        if service == "http_decoy" or etype.startswith("http_"):
            seen.add("HTTP")
        elif service == "ssh_decoy" or etype.startswith("ssh_"):
            seen.add("SSH")
        elif service == "smb_decoy" or etype.startswith("smb_"):
            seen.add("SMB")
        elif service == "redis_decoy" or etype.startswith("redis_"):
            seen.add("REDIS")
    return [p for p in ("HTTP", "SSH", "SMB", "REDIS") if p in seen]


def _build_owner_behavior_chips(risk_breakdown: list[dict[str, Any]]) -> list[str]:
    """Build plain-English owner chips from triggered scoring rule IDs."""
    rule_ids = {str(r.get("rule_id", "")) for r in risk_breakdown}
    chips: list[str] = []
    if "http_sensitive_path" in rule_ids or "http_multiple_probes" in rule_ids:
        chips.append("Probed Admin Login")
    if "ssh_login_attempt" in rule_ids or "ssh_post_login_recon" in rule_ids:
        chips.append("Tried Remote Control")
    if "smb_share_probe" in rule_ids:
        chips.append("Searched Shared Folders")
    if "redis_destructive_command" in rule_ids:
        chips.append("Tried to Wipe or Reconfigure Database")
    elif "redis_probe" in rule_ids:
        chips.append("Probed Internal Database")
    if not chips:
        chips.append("Checked Decoy Portal")
    return chips


def _project_owner_incident(
    incident: dict[str, Any],
    *,
    include_timeline: bool = False,
    timeline: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Project an incident strictly for the owner role (no SOC/MITRE/IOC/raw details)."""
    device_name = incident.get("friendly_name") or incident.get("device_name") or resolve_friendly_name(str(incident.get("source_ip", "")))
    source_timeline = timeline if timeline is not None else (incident.get("timeline") or [])
    projected: dict[str, Any] = {
        "id": incident["id"],
        "source_ip": incident["source_ip"],
        "device_name": device_name,
        "friendly_name": device_name,
        "status": incident["status"],
        "enforced": incident.get("enforced"),
        "blocking_failed": bool(incident.get("blocking_failed", False)),
        "reason": incident.get("reason", ""),
        "owner_summary": incident.get("owner_summary") or incident.get("reason", ""),
        "event_count": incident.get("event_count", 0),
        "first_seen": incident.get("first_seen"),
        "last_seen": incident.get("last_seen"),
        "decided_by": incident.get("decided_by"),
        "decided_at": incident.get("decided_at"),
        "protocols": list(incident.get("protocols") or _build_owner_protocols(source_timeline)),
        "behavior_chips": list(
            incident.get("behavior_chips")
            or _build_owner_behavior_chips(incident.get("risk_breakdown") or [])
        ),
    }
    if include_timeline:
        projected["timeline"] = [
            {
                "id": ev["id"],
                "timestamp": ev["timestamp"],
                "honeypot_service": ev["honeypot_service"],
                "event_type": ev["event_type"],
            }
            for ev in source_timeline
        ]
    return projected


def _load_incident_protocols(incident_id: int) -> list[str]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT honeypot_service, event_type FROM events WHERE incident_id = ?",
            (incident_id,),
        ).fetchall()
        return _build_owner_protocols([dict(r) for r in rows])
    finally:
        conn.close()


def _enrich_incident(
    conn: Any,
    inc_row: Any,
    include_timeline: bool,
    enforced_ips: Any = _ENFORCED_UNSET,
) -> dict[str, Any]:
    inc_id = int(inc_row["id"])
    source_ip = inc_row["source_ip"]
    event_rows = conn.execute(
        """
        SELECT * FROM events
        WHERE incident_id = ?
        ORDER BY timestamp ASC, id ASC
        """,
        (inc_id,),
    ).fetchall()
    if not event_rows:
        event_rows = conn.execute(
            """
            SELECT * FROM events
            WHERE source_ip = ? AND timestamp >= ? AND timestamp <= ?
            ORDER BY timestamp ASC, id ASC
            """,
            (source_ip, inc_row["first_seen"], inc_row["last_seen"]),
        ).fetchall()

    timeline = [_format_event_row(r) for r in event_rows]
    analysis = analyze_incident_events(
        source_ip,
        timeline,
        status=inc_row["status"],
        include_replay_steps=include_timeline,
    )
    live_enforced = (
        get_enforced_ips() if enforced_ips is _ENFORCED_UNSET else enforced_ips
    )
    enforced_flag: bool | None = (
        source_ip in live_enforced if live_enforced is not None else None
    )

    payload = {
        "id": inc_id,
        "source_ip": source_ip,
        "friendly_name": analysis["friendly_name"],
        "status": inc_row["status"],
        "enforced": enforced_flag,
        "severity": inc_row["severity"],
        # Generate owner summary at read time so it always reflects live status
        # with plain, jargon-free language.
        "reason": analysis["owner_summary"],
        "event_count": int(inc_row["event_count"]),
        "first_seen": inc_row["first_seen"],
        "last_seen": inc_row["last_seen"],
        "decided_by": inc_row["decided_by"],
        "decided_at": inc_row["decided_at"],
        "risk_score": analysis["risk_score"],
        "risk_tier": analysis["risk_tier"],
        "risk_breakdown": analysis["risk_breakdown"],
        "mitre_tags": analysis["mitre_tags"],
        "iocs": analysis["iocs"],
        "owner_summary": analysis["owner_summary"],
        "protocols": _build_owner_protocols(timeline),
        "behavior_chips": _build_owner_behavior_chips(analysis["risk_breakdown"]),
    }
    if include_timeline:
        payload["timeline"] = timeline
        payload["replay_steps"] = analysis.get("replay_steps", [])
    return payload


@app.post("/api/ws-ticket")
async def create_ws_ticket(
    user: AuthUser = Depends(require_operator),
) -> dict[str, Any]:
    now = time.monotonic()
    _prune_ws_tickets(now)
    ticket = secrets.token_urlsafe(24)
    _WS_TICKETS[ticket] = (user.actor, user.role, now + WS_TICKET_TTL_SECONDS)
    return {"ticket": ticket, "expires_in": int(WS_TICKET_TTL_SECONDS)}


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    if not _is_allowed_ws_origin(websocket.headers.get("origin")):
        await websocket.close(code=1008)
        return

    role = "analyst"
    if not is_auth_disabled():
        now = time.monotonic()
        _prune_ws_tickets(now)
        ticket = websocket.query_params.get("ticket")
        if not ticket:
            await websocket.close(code=1008)
            return
        entry = _WS_TICKETS.pop(ticket, None)
        if entry is None or entry[2] <= now:
            await websocket.close(code=1008)
            return
        role = entry[1]

    await ws_manager.connect(websocket, role=role)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


@app.post("/api/auth/login")
async def login(body: LoginRequest, request: Request) -> dict[str, Any]:
    client_ip = request.client.host if request.client else "unknown"
    is_strict_loopback = client_ip in LOOPBACK_HOSTS
    now = time.monotonic()
    recent_failures = _prune_login_attempts(client_ip, now)
    global_failures = _prune_global_login_attempts(now)
    if (
        len(recent_failures) >= LOGIN_RATE_LIMIT_MAX_FAILURES
        or (
            not is_strict_loopback
            and len(global_failures) >= GLOBAL_LOGIN_RATE_LIMIT_MAX_FAILURES
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again in 60 seconds.",
        )

    user = authenticate_credentials(
        pin=body.pin,
        username=body.username,
        password=body.password,
    )
    if user is None:
        recent_failures.append(now)
        _FAILED_LOGIN_ATTEMPTS[client_ip] = recent_failures
        if not is_strict_loopback:
            global_failures.append(now)
        await asyncio.to_thread(
            append_audit,
            f"client:{client_ip}",
            "login_failed",
            {
                "client_ip": client_ip,
                "attempted_mode": "pin" if body.pin else "credentials",
            },
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    ttl = get_token_ttl_seconds()
    token = create_token(actor=user.actor, role=user.role, ttl_seconds=ttl)
    await asyncio.to_thread(
        append_audit,
        user.actor,
        "login_succeeded",
        {"client_ip": client_ip, "role": user.role},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "actor": user.actor,
        "role": user.role,
        "expires_in": ttl,
    }


@app.get("/api/auth/me")
async def auth_me(user: AuthUser = Depends(get_current_user)) -> dict[str, str]:
    return {"actor": user.actor, "role": user.role}


@app.get("/api/health")
async def health_check() -> dict[str, Any]:
    audit_valid = await asyncio.to_thread(_get_cached_audit_valid)
    return {
        "status": "ok",
        "timestamp": utc_now_iso(),
        "audit_valid": audit_valid,
        "dropped_events": get_dropped_events_count(),
    }


@app.post("/api/events", status_code=201)
async def ingest_event(
    event: HoneypotEventIn,
    request: Request,
    _ingest_actor: str = Depends(verify_ingest_key),
) -> dict[str, Any]:
    if not _is_loopback_client(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Event ingestion is restricted to loopback addresses",
        )
    is_destructive_redis = (
        event.event_type == "redis_destructive"
        or (
            (
                event.honeypot_service.lower() == "redis_decoy"
                or event.event_type.lower() == "redis_probe"
            )
            and _is_destructive_redis_event({"details": event.details})
        )
    )
    if not is_destructive_redis and not check_ingest_rate_limit(
        event.source_ip, event.honeypot_service, event.event_type
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Per-source event rate limit exceeded",
        )
    result = await asyncio.to_thread(process_event, event)
    analyst_event_payload = {
        "event_id": result["event_id"],
        "source_ip": event.source_ip,
        "friendly_name": result["friendly_name"],
        "honeypot_service": event.honeypot_service,
        "event_type": event.event_type,
        "risk_score": result["risk_score"],
        "risk_tier": result["risk_tier"],
    }
    owner_event_payload = {
        "event_id": result["event_id"],
        "source_ip": event.source_ip,
        "device_name": result["friendly_name"],
        "friendly_name": result["friendly_name"],
        "honeypot_service": event.honeypot_service,
        "event_type": event.event_type,
    }
    await ws_manager.broadcast(
        "event_received",
        analyst_event_payload,
        owner_data=owner_event_payload,
    )
    if result["incident"] is not None:
        inc = result["incident"]
        protocols = await asyncio.to_thread(_load_incident_protocols, inc["id"])
        inc["protocols"] = protocols
        inc["behavior_chips"] = _build_owner_behavior_chips(
            inc.get("risk_breakdown") or []
        )
        owner_inc = _project_owner_incident(inc, include_timeline=False)
        await ws_manager.broadcast("incident_updated", inc, owner_data=owner_inc)
        schedule_incident_alert(inc)
    if result["quarantine"] is not None:
        await ws_manager.broadcast("quarantine_changed", result["quarantine"])
    return result


@app.get("/api/events")
async def list_events(
    source_ip: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    _user: AuthUser = Depends(require_analyst),
) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        if source_ip:
            rows = conn.execute(
                "SELECT * FROM events WHERE source_ip = ? ORDER BY id DESC LIMIT ?",
                (source_ip, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_format_event_row(row) for row in rows]
    finally:
        conn.close()


@app.get("/api/devices")
async def list_devices(
    _user: AuthUser = Depends(require_operator),
) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT d.*, COUNT(e.id) AS event_count
            FROM devices d
            LEFT JOIN events e ON e.source_ip = d.ip_address
            GROUP BY d.id
            ORDER BY d.last_seen DESC
            """
        ).fetchall()
        devices: list[dict[str, Any]] = []
        for row in rows:
            q_row = conn.execute(
                """
                SELECT status FROM quarantines
                WHERE ip_address = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (row["ip_address"],),
            ).fetchone()
            devices.append(
                {
                    "id": int(row["id"]),
                    "ip_address": row["ip_address"],
                    "friendly_name": resolve_friendly_name(row["ip_address"]),
                    "mac_address": row["mac_address"],
                    "zone": row["zone"],
                    "status": row["status"],
                    "first_seen": row["first_seen"],
                    "last_seen": row["last_seen"],
                    "event_count": int(row["event_count"]),
                    "quarantine_status": q_row["status"] if q_row else None,
                }
            )
        return devices
    finally:
        conn.close()


@app.get("/api/incidents")
async def list_incidents(
    view: str | None = Query(default=None),
    user: AuthUser = Depends(require_operator),
) -> list[dict[str, Any]]:
    def _load() -> list[dict[str, Any]]:
        enforced_ips = get_enforced_ips()
        conn = get_connection()
        try:
            rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
            incidents = [
                _enrich_incident(
                    conn, row, include_timeline=False, enforced_ips=enforced_ips
                )
                for row in rows
            ]
            if view == "owner":
                incidents = [inc for inc in incidents if inc["risk_tier"] != "noise"]
            if user.role == "owner":
                return [
                    _project_owner_incident(inc, include_timeline=False)
                    for inc in incidents
                ]
            return incidents
        finally:
            conn.close()

    return await asyncio.to_thread(_load)


@app.get("/api/incidents/{incident_id}")
async def get_incident(
    incident_id: int,
    user: AuthUser = Depends(require_operator),
) -> dict[str, Any]:
    def _load() -> dict[str, Any]:
        conn = get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            enriched = _enrich_incident(conn, row, include_timeline=True)
            if user.role == "owner":
                return _project_owner_incident(enriched, include_timeline=True)
            return enriched
        finally:
            conn.close()

    return await asyncio.to_thread(_load)


@app.get("/api/incidents/{incident_id}/export")
async def export_incident(
    incident_id: int,
    format: str = Query(..., alias="format"),
    user: AuthUser = Depends(require_operator),
) -> Response:
    fmt = format.strip().lower()
    if fmt not in ("stix", "blocklist", "brief"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported export format; expected one of: stix, blocklist, brief",
        )

    if fmt in ("stix", "blocklist") and user.role != "analyst":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst role required for threat-intel exports",
        )

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        enriched = _enrich_incident(conn, row, include_timeline=True)
    finally:
        conn.close()

    append_audit(
        actor=user.actor,
        action="incident_exported",
        payload={"incident_id": incident_id, "format": fmt},
    )

    if fmt == "stix":
        content = json.dumps(build_stix_bundle(enriched), indent=2)
        return Response(
            content=content,
            media_type="application/stix+json;version=2.1",
            headers={
                "Content-Disposition": f'attachment; filename="hmg-incident-{incident_id}.stix.json"'
            },
        )
    if fmt == "blocklist":
        content = build_blocklist(enriched)
        return Response(
            content=content,
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="hmg-incident-{incident_id}.txt"'
            },
        )
    content = build_owner_brief_html(enriched)
    return Response(
        content=content,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="hmg-incident-{incident_id}.html"'
        },
    )


@app.post("/api/quarantine/{ip}")
async def manual_quarantine(
    ip: str,
    user: AuthUser = Depends(require_operator),
) -> dict[str, Any]:
    friendly_name = resolve_friendly_name(ip)
    reason = f"{friendly_name} was manually blocked by {user.actor}."
    try:
        q_result = await asyncio.to_thread(quarantine_ip, ip, reason=reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (subprocess.CalledProcessError, FileNotFoundError, PermissionError) as exc:
        logger.warning("Manual quarantine failed for %s: %s", ip, exc)
        await asyncio.to_thread(
            append_audit,
            user.actor,
            "manual_quarantine_failed",
            {"ip": ip, "friendly_name": friendly_name, "error": str(exc)},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Blocking failed for {ip}: firewall command unavailable or denied",
        ) from exc

    def _persist_quarantine() -> dict[str, Any]:
        now_iso = utc_now_iso()
        with source_lock(ip):
            conn = get_connection()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO devices (ip_address, zone, status, first_seen, last_seen)
                        VALUES (?, 'lan', 'quarantined', ?, ?)
                        ON CONFLICT(ip_address) DO UPDATE SET
                            status = 'quarantined',
                            last_seen = excluded.last_seen
                        """,
                        (ip, now_iso, now_iso),
                    )
                    inc_row = conn.execute(
                        """
                        SELECT * FROM incidents
                        WHERE source_ip = ?
                          AND status IN ('pending_approval', 'auto_quarantined', 'quarantined')
                        ORDER BY id DESC
                        LIMIT 1
                        """,
                        (ip,),
                    ).fetchone()
                    if inc_row is not None:
                        incident_id = int(inc_row["id"])
                        conn.execute(
                            """
                            UPDATE incidents
                            SET status = 'quarantined', decided_by = ?, decided_at = ?
                            WHERE id = ?
                            """,
                            (user.actor, now_iso, incident_id),
                        )
                    else:
                        cur = conn.execute(
                            """
                            INSERT INTO incidents (
                                source_ip, status, severity, reason, event_count,
                                first_seen, last_seen, decided_by, decided_at
                            )
                            VALUES (?, 'quarantined', 'high', ?, 0, ?, ?, ?, ?)
                            """,
                            (ip, reason, now_iso, now_iso, user.actor, now_iso),
                        )
                        incident_id = int(cur.lastrowid)

                    if q_result["action"] == "quarantined":
                        conn.execute(
                            """
                            INSERT INTO quarantines (
                                incident_id, ip_address, status, rule_handle,
                                reason, created_at, created_by
                            )
                            VALUES (?, ?, 'quarantined', ?, ?, ?, ?)
                            """,
                            (
                                incident_id,
                                ip,
                                f"{NFT_SET_NAME}:{ip}",
                                reason,
                                now_iso,
                                user.actor,
                            ),
                        )

                    refreshed = conn.execute(
                        "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                    ).fetchone()
                    result_inc = _enrich_incident(conn, refreshed, include_timeline=False)
            finally:
                conn.close()

        append_audit(
            actor=user.actor,
            action="manual_quarantined",
            payload={
                "ip": ip,
                "friendly_name": friendly_name,
                "incident_id": result_inc["id"],
                "timeout_seconds": q_result.get("timeout_seconds"),
            },
        )
        return result_inc

    updated_incident = await asyncio.to_thread(_persist_quarantine)
    owner_incident = _project_owner_incident(updated_incident, include_timeline=False)
    await ws_manager.broadcast("quarantine_changed", q_result)
    await ws_manager.broadcast(
        "incident_updated", updated_incident, owner_data=owner_incident
    )
    return {
        "quarantine": q_result,
        "incident": owner_incident if user.role == "owner" else updated_incident,
    }


@app.post("/api/release/{ip}")
async def manual_release(
    ip: str,
    user: AuthUser = Depends(require_operator),
) -> dict[str, Any]:
    try:
        release_result = await asyncio.to_thread(release_ip, ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (subprocess.CalledProcessError, FileNotFoundError, PermissionError) as exc:
        logger.warning("Manual release failed for %s: %s", ip, exc)
        await asyncio.to_thread(
            append_audit,
            user.actor,
            "quarantine_release_failed",
            {"ip": ip, "error": str(exc)},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Release failed for {ip}: firewall command unavailable or denied",
        ) from exc

    def _persist_release() -> list[dict[str, Any]]:
        now_iso = utc_now_iso()
        with source_lock(ip):
            conn = get_connection()
            result_list: list[dict[str, Any]] = []
            try:
                with conn:
                    conn.execute(
                        "UPDATE devices SET status = 'active' WHERE ip_address = ?",
                        (ip,),
                    )
                    conn.execute(
                        """
                        UPDATE quarantines
                        SET status = 'released', released_at = ?, released_by = ?
                        WHERE ip_address = ? AND status IN ('auto_quarantined', 'quarantined')
                        """,
                        (now_iso, user.actor, ip),
                    )
                    target_rows = conn.execute(
                        """
                        SELECT id FROM incidents
                        WHERE source_ip = ?
                          AND status IN ('auto_quarantined', 'quarantined', 'pending_approval')
                        """,
                        (ip,),
                    ).fetchall()
                    for r in target_rows:
                        inc_id = int(r["id"])
                        conn.execute(
                            """
                            UPDATE incidents
                            SET status = 'released', decided_by = ?, decided_at = ?
                            WHERE id = ?
                            """,
                            (user.actor, now_iso, inc_id),
                        )
                        refreshed = conn.execute(
                            "SELECT * FROM incidents WHERE id = ?", (inc_id,)
                        ).fetchone()
                        result_list.append(
                            _enrich_incident(conn, refreshed, include_timeline=False)
                        )
            finally:
                conn.close()

        append_audit(
            actor=user.actor,
            action="quarantine_released",
            payload={
                "ip": ip,
                "friendly_name": resolve_friendly_name(ip),
                "removed": release_result.get("removed"),
                "incident_ids": [inc["id"] for inc in result_list],
            },
        )
        return result_list

    updated_incidents = await asyncio.to_thread(_persist_release)
    owner_incidents = [
        _project_owner_incident(inc, include_timeline=False)
        for inc in updated_incidents
    ]
    await ws_manager.broadcast("quarantine_changed", release_result)
    for inc, owner_inc in zip(updated_incidents, owner_incidents):
        await ws_manager.broadcast("incident_updated", inc, owner_data=owner_inc)
    return {
        "release": release_result,
        "incidents": owner_incidents if user.role == "owner" else updated_incidents,
    }


@app.post("/api/incidents/{incident_id}/dismiss")
async def dismiss_incident(
    incident_id: int,
    user: AuthUser = Depends(require_operator),
) -> dict[str, Any]:
    def _persist_dismiss() -> dict[str, Any]:
        now_iso = utc_now_iso()
        lookup_conn = get_connection()
        try:
            initial_row = lookup_conn.execute(
                "SELECT source_ip FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            if initial_row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            target_ip = str(initial_row["source_ip"])
        finally:
            lookup_conn.close()

        with source_lock(target_ip):
            conn = get_connection()
            try:
                with conn:
                    row = conn.execute(
                        "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                    ).fetchone()
                    if row is None:
                        raise HTTPException(status_code=404, detail="Incident not found")
                    enforced_ips = get_enforced_ips()
                    if enforced_ips is None:
                        raise HTTPException(
                            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="Cannot verify firewall state before dismissing",
                        )
                    if row["source_ip"] in enforced_ips:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="Unblock device before dismissing",
                        )
                    conn.execute(
                        """
                        UPDATE incidents
                        SET status = 'dismissed', decided_by = ?, decided_at = ?
                        WHERE id = ?
                        """,
                        (user.actor, now_iso, incident_id),
                    )
                    refreshed = conn.execute(
                        "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                    ).fetchone()
                    result_inc = _enrich_incident(
                        conn, refreshed, include_timeline=False, enforced_ips=enforced_ips
                    )
            finally:
                conn.close()

        append_audit(
            actor=user.actor,
            action="incident_dismissed",
            payload={
                "incident_id": incident_id,
                "source_ip": result_inc["source_ip"],
                "friendly_name": result_inc["friendly_name"],
            },
        )
        return result_inc

    updated = await asyncio.to_thread(_persist_dismiss)
    owner_updated = _project_owner_incident(updated, include_timeline=False)
    await ws_manager.broadcast(
        "incident_updated", updated, owner_data=owner_updated
    )
    return owner_updated if user.role == "owner" else updated


@app.get("/api/firewall/rules")
async def list_firewall_rules(
    _user: AuthUser = Depends(require_analyst),
) -> dict[str, Any]:
    try:
        raw_output = await asyncio.to_thread(list_table_ruleset)
    except (subprocess.CalledProcessError, FileNotFoundError, PermissionError):
        return {
            "table": f"{NFT_TABLE_FAMILY} {NFT_TABLE_NAME}",
            "set": NFT_SET_NAME,
            "raw": "# nftables unavailable (run setup_lab.sh or set HMG_NFT_DRY_RUN=1)",
            "rules": [],
            "elements": [],
            "count": 0,
            "available": False,
        }
    elements = parse_nft_set_elements(raw_output)
    return {
        "table": f"{NFT_TABLE_FAMILY} {NFT_TABLE_NAME}",
        "set": NFT_SET_NAME,
        "raw": raw_output,
        "rules": elements,
        "elements": elements,
        "count": len(elements),
        "available": True,
    }


@app.get("/api/audit")
async def list_audit_records(
    limit: int = Query(default=200, ge=1, le=1000),
    _user: AuthUser = Depends(require_analyst),
) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [
            {
                "id": int(row["id"]),
                "timestamp": row["timestamp"],
                "actor": row["actor"],
                "action": row["action"],
                "payload_json": row["payload_json"],
                "prev_hash": row["prev_hash"],
                "curr_hash": row["curr_hash"],
            }
            for row in rows
        ]
    finally:
        conn.close()


@app.get("/api/audit/verify")
async def verify_audit(
    _user: AuthUser = Depends(require_analyst),
) -> dict[str, Any]:
    result = await asyncio.to_thread(verify_audit_chain)
    _HEALTH_AUDIT_CACHE["valid"] = bool(result.get("valid"))
    _HEALTH_AUDIT_CACHE["checked_at"] = time.monotonic()
    return result


@app.get("/api/settings")
async def get_settings(
    _user: AuthUser = Depends(require_analyst),
) -> dict[str, Any]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT key, value_json FROM settings").fetchall()
        result: dict[str, Any] = {
            row["key"]: json.loads(row["value_json"]) for row in rows
        }
        result.setdefault("auto_block_enabled", get_auto_block_enabled())
        result["alerts_configured"] = get_alerts_configured()
        return result
    finally:
        conn.close()


@app.get("/api/protection")
async def get_protection(
    _user: AuthUser = Depends(require_operator),
) -> dict[str, bool]:
    enabled = get_auto_block_enabled()
    return {"auto_block": enabled, "auto_block_enabled": enabled}


@app.post("/api/protection")
async def update_protection(
    body: ProtectionUpdateRequest,
    request: Request,
    user: AuthUser = Depends(require_operator),
) -> dict[str, bool]:
    current = get_auto_block_enabled()
    if body.auto_block is not None:
        new_value = body.auto_block
    elif body.auto_block_enabled is not None:
        new_value = body.auto_block_enabled
    else:
        new_value = not current

    # Owner must confirm their PIN to disable automatic blocking (rate-limited).
    if user.role == "owner" and new_value is False:
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        recent_failures = _prune_login_attempts(client_ip, now)
        if len(recent_failures) >= LOGIN_RATE_LIMIT_MAX_FAILURES:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Try again in 60 seconds.",
            )
        pin_value = (body.pin or "").strip()
        if not pin_value or authenticate_credentials(pin=pin_value) is None:
            recent_failures.append(now)
            _FAILED_LOGIN_ATTEMPTS[client_ip] = recent_failures
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Valid Owner PIN required to turn off automatic blocking.",
            )

    _set_auto_block_setting(new_value, actor=user.actor, action="protection_updated")
    payload = {"auto_block": new_value, "auto_block_enabled": new_value}
    await ws_manager.broadcast("settings_updated", payload)
    return payload


@app.post("/api/settings/auto-block")
async def toggle_auto_block(
    request: Request,
    body: AutoBlockToggleRequest | None = None,
    user: AuthUser = Depends(require_analyst),
) -> dict[str, Any]:
    desired: bool | None = None
    if body is not None and body.auto_block_enabled is not None:
        desired = body.auto_block_enabled
    elif body is not None and body.enabled is not None:
        desired = body.enabled
    return await update_protection(
        ProtectionUpdateRequest(auto_block=desired),
        request=request,
        user=user,
    )


FRONTEND_DIST_DIR = Path(__file__).resolve().parent.parent / "frontend" / "dist"
FRONTEND_ASSETS_DIR = FRONTEND_DIST_DIR / "assets"
FRONTEND_INDEX_FILE = FRONTEND_DIST_DIR / "index.html"

if FRONTEND_ASSETS_DIR.is_dir():
    app.mount(
        "/assets",
        StaticFiles(directory=str(FRONTEND_ASSETS_DIR)),
        name="frontend-assets",
    )


@app.get("/{full_path:path}", include_in_schema=False)
async def serve_spa(full_path: str) -> Response:
    if (
        full_path == "api"
        or full_path.startswith("api/")
        or full_path == "ws"
        or full_path.startswith("ws/")
    ):
        raise HTTPException(status_code=404, detail="Not found")
    if not FRONTEND_INDEX_FILE.is_file():
        raise HTTPException(status_code=404, detail="Frontend build not found")
    if full_path:
        dist_root = FRONTEND_DIST_DIR.resolve()
        candidate = (FRONTEND_DIST_DIR / full_path).resolve()
        if candidate.is_file() and candidate.is_relative_to(dist_root):
            return FileResponse(str(candidate))
    return FileResponse(str(FRONTEND_INDEX_FILE))
