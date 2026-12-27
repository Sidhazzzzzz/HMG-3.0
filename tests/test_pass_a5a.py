"""Pass A.5a security and truthful-state regression tests (existing tests untouched)."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.auth import DEFAULT_INGEST_KEY, validate_security_config
from backend.containment import get_active_rules, reset_dry_run_rules
from backend.db import init_db, verify_audit_chain
from backend.main import app, reset_login_rate_limiter
from honeypots.common import validate_ingest_key_config

INGEST_HEADERS = {"X-HMG-Ingest-Key": DEFAULT_INGEST_KEY}


def _login_headers(client: TestClient, **payload: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json=payload)
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "test_a5a.db"
    monkeypatch.setenv("HMG_DB_PATH", str(db_file))
    monkeypatch.setenv("HMG_NFT_DRY_RUN", "1")
    monkeypatch.setenv("HMG_AUTH_DISABLED", "false")
    monkeypatch.setenv("HMG_ALLOW_DEV_DEFAULTS", "1")
    reset_dry_run_rules()
    reset_login_rate_limiter()
    init_db()
    with TestClient(app) as client:
        yield client
    reset_dry_run_rules()
    reset_login_rate_limiter()


def test_refuses_default_secrets_without_dev_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HMG_ALLOW_DEV_DEFAULTS", "0")
    monkeypatch.setenv("HMG_AUTH_DISABLED", "false")
    monkeypatch.delenv("HMG_OWNER_PIN", raising=False)
    monkeypatch.delenv("HMG_ANALYST_PASSWORD", raising=False)
    monkeypatch.delenv("HMG_INGEST_KEY", raising=False)
    monkeypatch.delenv("HMG_AUTH_SECRET", raising=False)

    with pytest.raises(RuntimeError, match="HMG_OWNER_PIN"):
        validate_security_config()
    with pytest.raises(RuntimeError, match="HMG_INGEST_KEY"):
        validate_ingest_key_config()

    # Public defaults must also be refused
    monkeypatch.setenv("HMG_OWNER_PIN", "1234")
    monkeypatch.setenv("HMG_ANALYST_PASSWORD", "hmg-analyst-2026")
    monkeypatch.setenv("HMG_INGEST_KEY", "hmg-ingest-local-2026")
    with pytest.raises(RuntimeError, match="Refusing to start"):
        validate_security_config()

    # Strong credentials still fail if HMG_AUTH_SECRET is missing or too short
    monkeypatch.setenv("HMG_OWNER_PIN", "948271")
    monkeypatch.setenv("HMG_ANALYST_PASSWORD", "Str0ng-Lab-Pass-!2026")
    monkeypatch.setenv("HMG_INGEST_KEY", "k9x-unique-ingest-secret-2026")
    with pytest.raises(RuntimeError, match="HMG_AUTH_SECRET"):
        validate_security_config()

    monkeypatch.setenv("HMG_AUTH_SECRET", "too-short")
    with pytest.raises(RuntimeError, match="HMG_AUTH_SECRET"):
        validate_security_config()

    # Strong secret still fails if HMG_AUTH_DISABLED=true in production
    monkeypatch.setenv("HMG_AUTH_SECRET", "s3cr3t-production-hmac-key-2026")
    monkeypatch.setenv("HMG_AUTH_DISABLED", "true")
    with pytest.raises(RuntimeError, match="HMG_AUTH_DISABLED"):
        validate_security_config()

    # Complete strong production config passes cleanly without dev flag
    monkeypatch.setenv("HMG_AUTH_DISABLED", "false")
    validate_security_config()
    validate_ingest_key_config()


def test_auth_enforces_minimum_secret_lengths_outside_dev_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HMG_ALLOW_DEV_DEFAULTS", "0")
    monkeypatch.setenv("HMG_AUTH_DISABLED", "false")
    monkeypatch.setenv("HMG_OWNER_PIN", "0000")  # < 6
    monkeypatch.setenv("HMG_ANALYST_PASSWORD", "x")  # < 12
    monkeypatch.setenv("HMG_INGEST_KEY", "shortkey")  # < 12
    monkeypatch.setenv("HMG_AUTH_SECRET", "short-hmac")  # < 16

    with pytest.raises(RuntimeError) as exc_info:
        validate_security_config()
    msg = str(exc_info.value)
    assert "HMG_OWNER_PIN" in msg
    assert "HMG_ANALYST_PASSWORD" in msg
    assert "HMG_INGEST_KEY" in msg
    assert "HMG_AUTH_SECRET" in msg

    # Exactly meeting minimums passes
    monkeypatch.setenv("HMG_OWNER_PIN", "654321")
    monkeypatch.setenv("HMG_ANALYST_PASSWORD", "StrongPass12")
    monkeypatch.setenv("HMG_INGEST_KEY", "IngestKey123")
    monkeypatch.setenv("HMG_AUTH_SECRET", "AuthSecret16Byte")
    validate_security_config()


def test_events_endpoint_rejects_non_loopback_clients(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = {
        "source_ip": "10.10.10.10",
        "target_ip": "10.10.10.1",
        "target_port": 8088,
        "honeypot_service": "http_decoy",
        "event_type": "http_probe",
        "details": {"path": "/"},
    }

    async def _run() -> tuple[int, int, int, int]:
        remote_transport = httpx.ASGITransport(app=app, client=("10.10.10.10", 54321))
        async with httpx.AsyncClient(
            transport=remote_transport, base_url="http://127.0.0.1:8000"
        ) as c:
            r_remote = await c.post(
                "/api/events", json=payload, headers=INGEST_HEADERS
            )

        v4_transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 54321))
        async with httpx.AsyncClient(
            transport=v4_transport, base_url="http://127.0.0.1:8000"
        ) as c:
            r_v4 = await c.post("/api/events", json=payload, headers=INGEST_HEADERS)

        v6_transport = httpx.ASGITransport(app=app, client=("::1", 54321))
        async with httpx.AsyncClient(
            transport=v6_transport, base_url="http://127.0.0.1:8000"
        ) as c:
            r_v6 = await c.post("/api/events", json=payload, headers=INGEST_HEADERS)

        monkeypatch.setenv("HMG_ALLOW_DEV_DEFAULTS", "0")
        tc_transport = httpx.ASGITransport(app=app, client=("testclient", 54321))
        async with httpx.AsyncClient(
            transport=tc_transport, base_url="http://127.0.0.1:8000"
        ) as c:
            r_tc = await c.post("/api/events", json=payload, headers=INGEST_HEADERS)

        return r_remote.status_code, r_v4.status_code, r_v6.status_code, r_tc.status_code

    remote_code, v4_code, v6_code, tc_code = asyncio.run(_run())
    assert remote_code == 403
    assert v4_code == 201
    assert v6_code == 201
    assert tc_code == 403


def test_spoofed_x_forwarded_for_cannot_bypass_login_rate_limit(
    api_client: TestClient,
) -> None:
    for i in range(5):
        resp = api_client.post(
            "/api/auth/login",
            json={"pin": "0000"},
            headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
        )
        assert resp.status_code == 401

    blocked = api_client.post(
        "/api/auth/login",
        json={"pin": "1234"},
        headers={"X-Forwarded-For": "203.0.113.99"},
    )
    assert blocked.status_code == 429


def test_protection_endpoint_requires_owner_pin_and_audits(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    assert api_client.get("/api/protection", headers=owner_headers).json()[
        "auto_block"
    ] is True
    assert api_client.get("/api/protection", headers=analyst_headers).json()[
        "auto_block"
    ] is True

    # Owner cannot use analyst-only settings endpoint
    assert (
        api_client.post("/api/settings/auto-block", headers=owner_headers).status_code
        == 403
    )

    # Disabling without PIN or with wrong PIN is rejected (403) and rate-limited
    assert (
        api_client.post(
            "/api/protection",
            headers=owner_headers,
            json={"auto_block": False},
        ).status_code
        == 403
    )
    for _ in range(4):
        assert (
            api_client.post(
                "/api/protection",
                headers=owner_headers,
                json={"auto_block": False, "pin": "9999"},
            ).status_code
            == 403
        )
    assert (
        api_client.post(
            "/api/protection",
            headers=owner_headers,
            json={"auto_block": False, "pin": "1234"},
        ).status_code
        == 429
    )

    # Reset limiter and verify valid PIN disables auto_block + logs audit
    reset_login_rate_limiter()
    ok_off = api_client.post(
        "/api/protection",
        headers=owner_headers,
        json={"auto_block": False, "pin": "1234"},
    )
    assert ok_off.status_code == 200
    assert ok_off.json()["auto_block"] is False

    # Re-enabling works cleanly without PIN
    ok_on = api_client.post(
        "/api/protection",
        headers=owner_headers,
        json={"auto_block": True},
    )
    assert ok_on.status_code == 200
    assert ok_on.json()["auto_block"] is True

    audit = api_client.get("/api/audit", headers=analyst_headers).json()
    prot_entries = [r for r in audit if r["action"] == "protection_updated"]
    assert len(prot_entries) == 2
    assert prot_entries[0]["actor"] == "owner:clinic-staff"
    assert verify_audit_chain()["valid"] is True


def test_enforced_false_when_block_expired_and_no_unblock_reversal(
    api_client: TestClient,
) -> None:
    owner_headers = _login_headers(api_client, pin="1234")
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    # High-risk SSH sequence -> auto_quarantined & enforced=True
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
            "details": {"username": "root", "session_id": "exp-1"},
            "timestamp": "2026-12-22T10:00:00Z",
        },
    )
    r2 = api_client.post(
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
                "session_id": "exp-1",
            },
            "timestamp": "2026-12-22T10:00:20Z",
        },
    )
    inc_id = r2.json()["incident"]["id"]
    assert r2.json()["incident"]["status"] == "auto_quarantined"
    assert r2.json()["incident"]["enforced"] is True

    # Backend per-step replay_steps present and cumulative
    detail = api_client.get(
        f"/api/incidents/{inc_id}", headers=analyst_headers
    ).json()
    assert len(detail["replay_steps"]) == 2
    assert detail["replay_steps"][0]["cumulative_score"] == 35
    assert detail["replay_steps"][1]["cumulative_score"] == 80
    assert any(t["id"] == "T1087" for t in detail["replay_steps"][1]["mitre_tags"])

    # Owner summary contains zero jargon
    summary = detail["owner_summary"]
    assert "cat /etc/passwd" not in summary
    assert "SSH" not in summary
    assert "Unknown Device (10.10.10.10)" in summary
    assert "Clinic Billing Server" in summary

    # Owner Brief HTML puts raw details in "For your IT person" appendix
    brief = api_client.get(
        f"/api/incidents/{inc_id}/export?format=brief", headers=owner_headers
    )
    assert brief.status_code == 200
    assert "For your IT person" in brief.text
    assert "cat /etc/passwd" in brief.text.split("For your IT person", 1)[1]

    # Simulate 1h nftables timeout expiry: set emptied, DB status stays auto_quarantined
    reset_dry_run_rules()
    expired_view = api_client.get(
        f"/api/incidents/{inc_id}", headers=owner_headers
    ).json()
    assert expired_view["status"] == "auto_quarantined"
    assert expired_view["enforced"] is False

    # Manually unblock/release the host
    rel = api_client.post("/api/release/10.10.10.10", headers=owner_headers)
    assert rel.status_code == 200
    assert rel.json()["incidents"][0]["status"] == "released"

    # A single new low-risk event within 5 minutes MUST NOT re-block the host
    low = api_client.post(
        "/api/events",
        headers=INGEST_HEADERS,
        json={
            "source_ip": "10.10.10.10",
            "source_port": 51009,
            "target_ip": "10.10.10.1",
            "target_port": 8088,
            "honeypot_service": "http_decoy",
            "event_type": "http_sensitive_probe",
            "details": {"method": "GET", "path": "/admin"},
            "timestamp": "2026-12-22T10:01:00Z",
        },
    )
    assert low.status_code == 201
    assert low.json()["risk_score"] == 25
    assert low.json()["risk_tier"] == "noise"
    assert low.json()["quarantine"] is None
    assert get_active_rules() == []


def test_firewall_rules_returns_200_unavailable_when_nft_fails(
    api_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyst_headers = _login_headers(
        api_client, username="analyst", password="hmg-analyst-2026"
    )

    for exc in (
        subprocess.CalledProcessError(1, ["sudo", "-n", "nft"], stderr="No such file"),
        FileNotFoundError("nft not found"),
        PermissionError("sudo denied"),
    ):
        def _raise(_dry_run: bool | None = None, _exc: Exception = exc) -> str:
            raise _exc

        monkeypatch.setattr("backend.main.list_table_ruleset", _raise)
        resp = api_client.get("/api/firewall/rules", headers=analyst_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data == {
            "table": "inet hmg_guard",
            "set": "quarantined_ips",
            "raw": "# nftables unavailable (run setup_lab.sh or set HMG_NFT_DRY_RUN=1)",
            "rules": [],
            "elements": [],
            "count": 0,
            "available": False,
        }
