"""Async HTTP deception portal simulating a clinic/office billing admin app."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any
from urllib.parse import parse_qs

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from backend.models import HoneypotEventIn
from honeypots import common

logger = logging.getLogger("hmg.honeypots.http")

DEFAULT_HTTP_PORT = 8088

SENSITIVE_PATHS = {"/admin", "/login", "/backup.sql", "/.env", "/api/patients"}

PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>MedCare Clinic Billing Portal</title>
</head>
<body>
  <h1>MedCare Clinic Billing &amp; Patient Ledger v2.4</h1>
  <p>Internal Office Portal — Authorized Staff Only.</p>
  <ul>
    <li><a href="/login">Staff Sign In</a></li>
    <li><a href="/admin">Billing Administration</a></li>
    <li><a href="/api/patients">Patient Billing API</a></li>
  </ul>
</body>
</html>
"""

LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Sign In - MedCare Billing</title>
</head>
<body>
  <h2>Clinic Billing Portal Login</h2>
  <form method="post" action="/login">
    <label>Username: <input type="text" name="username" /></label><br />
    <label>Password: <input type="password" name="password" /></label><br />
    <button type="submit">Sign In</button>
  </form>
</body>
</html>
"""

FAKE_BACKUP_SQL = """-- MedCare Clinic Billing SQL Dump (synthetic decoy)
-- Host: 10.10.20.50    Database: clinic_billing
CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY,
    patient_ref VARCHAR(32) NOT NULL,
    amount_cents INTEGER NOT NULL,
    status VARCHAR(16) NOT NULL
);
INSERT INTO invoices VALUES (1001, 'PAT-88412', 24500, 'pending');
INSERT INTO invoices VALUES (1002, 'PAT-88419', 18000, 'paid');
"""


PASSWORD_KEYS = frozenset({"password", "passwd", "pwd", "secret"})


def _redact_credentials(data: dict[str, Any]) -> dict[str, Any]:
    """Redact raw password-like fields while preserving presence and length."""
    redacted: dict[str, Any] = {}
    password_length: int | None = None
    for key, value in data.items():
        if key.lower() in PASSWORD_KEYS:
            val_str = value if isinstance(value, str) else str(value)
            password_length = len(val_str)
            redacted[key] = "[REDACTED]"
        else:
            redacted[key] = value
    if password_length is not None:
        redacted["password_redacted"] = True
        redacted["password_length"] = password_length
    return redacted


MAX_BODY_BYTES = 4096
MAX_QUERY_KEYS = 20


def _extract_credentials(raw_body: bytes, content_type: str) -> dict[str, Any]:
    """Safely extract structured fields; never persist raw text or malformed JSON."""
    if not raw_body:
        return {}

    text = raw_body[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
    lowered_ct = content_type.lower()

    if "application/json" in lowered_ct:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return common.sanitize_details(_redact_credentials(parsed))
            return {"json_body": common.sanitize_details(parsed)}
        except json.JSONDecodeError:
            return {}

    if "application/x-www-form-urlencoded" in lowered_ct:
        parsed_qs = parse_qs(text, keep_blank_values=True)
        extracted = {k: v[0] if len(v) == 1 else v for k, v in parsed_qs.items()}
        return common.sanitize_details(_redact_credentials(extracted))

    return {}


def create_http_decoy_app(
    bind_host: str | None = None,
    bind_port: int | None = None,
) -> FastAPI:
    """Create the FastAPI application for the HTTP billing portal honeypot."""
    target_ip = bind_host or common.get_bind_host("HMG_HTTP_HOST")
    target_port = (
        bind_port
        if bind_port is not None
        else common.get_bind_port("HMG_HTTP_PORT", DEFAULT_HTTP_PORT)
    )

    app = FastAPI(title="MedCare Clinic Billing Portal", docs_url=None, redoc_url=None)

    def _build_response(method: str, path: str) -> Response:
        if path == "/":
            return HTMLResponse(content=PORTAL_HTML, status_code=200)
        if path == "/login" and method == "GET":
            return HTMLResponse(content=LOGIN_HTML, status_code=200)
        if path == "/login":
            return JSONResponse(
                content={"detail": "Invalid clinic administrator credentials"},
                status_code=401,
            )
        if path == "/admin":
            return JSONResponse(
                content={"detail": "Administrator session required"},
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="Clinic Billing Admin"'},
            )
        if path == "/backup.sql":
            return PlainTextResponse(
                content=FAKE_BACKUP_SQL,
                status_code=200,
                media_type="application/sql",
            )
        if path == "/.env":
            return JSONResponse(
                content={"detail": "Forbidden: environment file access restricted"},
                status_code=403,
            )
        if path == "/api/patients":
            return JSONResponse(
                content={"detail": "Missing or expired bearer token"},
                status_code=401,
            )
        return JSONResponse(
            content={"detail": "Forbidden or unmapped endpoint", "path": path},
            status_code=403,
        )

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
    )
    async def catch_all(request: Request, full_path: str = "") -> Response:
        path = ("/" + full_path.lstrip("/") if full_path else "/")[:256]
        method = request.method.upper()
        client_host = request.client.host if request.client else "unknown"
        client_port = request.client.port if request.client else None
        user_agent = request.headers.get("user-agent", "")[:256]
        query_param_keys = [
            str(k)[:64] for k in list(request.query_params.keys())[:MAX_QUERY_KEYS]
        ]

        content_type = request.headers.get("content-type", "")
        raw_body = await request.body()
        credentials = _extract_credentials(raw_body, content_type)

        response = _build_response(method, path)

        has_body = len(raw_body) > 0 and method in {"POST", "PUT", "PATCH"}
        is_sensitive = path in SENSITIVE_PATHS
        if has_body or (bool(credentials) and method in {"POST", "PUT", "PATCH"}):
            event_type = "http_credential_probe"
            severity = "critical"
        elif is_sensitive:
            event_type = "http_sensitive_probe"
            severity = "critical" if path in {"/.env", "/backup.sql"} else "high"
        else:
            event_type = "http_probe"
            severity = "medium" if path == "/" else "high"

        details: dict[str, Any] = {
            "method": method,
            "path": path,
            "query_param_keys": query_param_keys,
            "user_agent": user_agent,
            "status_code": response.status_code,
        }
        if raw_body:
            details["body_meta"] = {
                "content_type": (
                    content_type.split(";", 1)[0].strip().lower()[:64] or "unknown"
                ),
                "body_length": len(raw_body),
            }
        if credentials:
            details["credentials"] = credentials

        logger.info(
            "HTTP decoy hit from %s:%s -> %s %s (%s)",
            client_host,
            client_port,
            method,
            path,
            response.status_code,
        )

        event = HoneypotEventIn(
            source_ip=client_host,
            source_port=client_port,
            target_ip=target_ip,
            target_port=target_port,
            protocol="tcp",
            honeypot_service="http_decoy",
            event_type=event_type,
            severity=severity,
            details=details,
        )
        await common.emit_event(event)
        return response

    return app


def create_uvicorn_server(
    host: str | None = None,
    port: int | None = None,
) -> uvicorn.Server:
    """Build a configurable uvicorn Server instance for the HTTP decoy."""
    bind_host = host or common.get_bind_host("HMG_HTTP_HOST")
    bind_port = (
        port
        if port is not None
        else common.get_bind_port("HMG_HTTP_PORT", DEFAULT_HTTP_PORT)
    )
    app = create_http_decoy_app(bind_host=bind_host, bind_port=bind_port)
    config = uvicorn.Config(
        app,
        host=bind_host,
        port=bind_port,
        log_level="warning",
        access_log=False,
    )
    return uvicorn.Server(config)


async def run_http_decoy(
    host: str | None = None,
    port: int | None = None,
) -> None:
    """Run the HTTP decoy until cancelled."""
    server = create_uvicorn_server(host=host, port=port)
    logger.info(
        "Starting HTTP decoy on %s:%s",
        server.config.host,
        server.config.port,
    )
    await server.serve()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(run_http_decoy())
    except KeyboardInterrupt:
        pass
