"""Shared configuration and async telemetry emitter for HMG 3.0 honeypots."""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from backend.models import HoneypotEventIn

logger = logging.getLogger("hmg.honeypots")

DEFAULT_BIND_HOST = "10.10.10.1"
DEFAULT_BACKEND_URL = "http://127.0.0.1:8000/api/events"
DEFAULT_INGEST_KEY = "hmg-ingest-local-2026"
DEFAULT_POST_TIMEOUT = 2.0


def get_bind_host(env_var: str, default: str = DEFAULT_BIND_HOST) -> str:
    """Resolve bind IP from service-specific env var, HMG_BIND_HOST, or default."""
    return os.environ.get(env_var) or os.environ.get("HMG_BIND_HOST") or default


def get_bind_port(env_var: str, default: int) -> int:
    """Resolve listen port from environment variable or default."""
    raw = os.environ.get(env_var)
    if raw is None or raw == "":
        return default
    return int(raw)


def get_backend_url() -> str:
    """Resolve the backend event ingestion endpoint."""
    return os.environ.get("HMG_BACKEND_URL", DEFAULT_BACKEND_URL)


def is_dev_defaults_allowed() -> bool:
    return os.environ.get("HMG_ALLOW_DEV_DEFAULTS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def get_ingest_key() -> str:
    """Resolve shared internal header key for event ingestion."""
    return os.environ.get("HMG_INGEST_KEY", DEFAULT_INGEST_KEY)


def validate_ingest_key_config() -> None:
    """Refuse honeypot runner startup with missing/default ingest key unless opted in."""
    if is_dev_defaults_allowed():
        return
    configured = os.environ.get("HMG_INGEST_KEY", "")
    if not configured or configured == DEFAULT_INGEST_KEY:
        raise RuntimeError(
            "Refusing to start honeypots with missing or default HMG_INGEST_KEY. "
            "Set a strong HMG_INGEST_KEY or HMG_ALLOW_DEV_DEFAULTS=1 for local dev/tests."
        )


SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "authorization",
    "access_token",
    "client_secret",
    "credential",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(tok in lowered for tok in SENSITIVE_KEY_TOKENS)


def sanitize_details(
    obj: Any,
    max_depth: int = 4,
    max_str_len: int = 256,
    max_items: int = 50,
) -> Any:
    """Recursively redact secret-like keys and cap depth, collection, and string sizes."""
    if max_depth <= 0 and isinstance(obj, (dict, list, tuple)):
        return "[TRUNCATED]"

    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for idx, (k, v) in enumerate(obj.items()):
            if idx >= max_items:
                break
            key_str = str(k)[:64]
            if key_str in ("password_redacted", "password_length"):
                cleaned[key_str] = v
            elif key_str.lower() == "credentials" and isinstance(v, dict):
                cleaned[key_str] = sanitize_details(
                    v,
                    max_depth=max_depth - 1,
                    max_str_len=max_str_len,
                    max_items=max_items,
                )
            elif _is_sensitive_key(key_str):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = sanitize_details(
                    v,
                    max_depth=max_depth - 1,
                    max_str_len=max_str_len,
                    max_items=max_items,
                )
        return cleaned

    if isinstance(obj, (list, tuple)):
        return [
            sanitize_details(
                item,
                max_depth=max_depth - 1,
                max_str_len=max_str_len,
                max_items=max_items,
            )
            for item in obj[:max_items]
        ]

    if isinstance(obj, str):
        if len(obj) > max_str_len:
            return obj[:max_str_len] + "...[TRUNCATED]"
        return obj

    return obj


async def emit_event(
    event: HoneypotEventIn,
    backend_url: str | None = None,
    timeout: float = DEFAULT_POST_TIMEOUT,
) -> bool:
    """POST a sanitized HoneypotEventIn payload to the backend without crashing."""
    url = backend_url or get_backend_url()
    payload = event.model_dump(mode="json")
    payload["details"] = sanitize_details(payload.get("details") or {})
    headers = {"X-HMG-Ingest-Key": get_ingest_key()}

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(url, json=payload, headers=headers)
            if response.status_code >= 400:
                logger.warning(
                    "Backend rejected honeypot event (%s -> %s): HTTP %s",
                    event.honeypot_service,
                    url,
                    response.status_code,
                )
                return False
            return True
    except httpx.HTTPError as exc:
        logger.warning(
            "Backend unreachable at %s while emitting %s event: %s",
            url,
            event.honeypot_service,
            exc,
        )
        return False
    except Exception as exc:  # pragma: no cover - defensive guard
        logger.warning(
            "Unexpected error emitting %s event to %s: %s",
            event.honeypot_service,
            url,
            exc,
        )
        return False
