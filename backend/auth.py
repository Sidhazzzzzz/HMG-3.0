"""Lightweight HMAC-SHA256 bearer token authentication and RBAC for HMG 3.0."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Literal

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

Role = Literal["owner", "analyst"]

DEFAULT_OWNER_PIN = "1234"
DEFAULT_ANALYST_USER = "analyst"
DEFAULT_ANALYST_PASSWORD = "hmg-analyst-2026"
DEFAULT_INGEST_KEY = "hmg-ingest-local-2026"
DEFAULT_TOKEN_TTL_SECONDS = 28800

_EPHEMERAL_SECRET = secrets.token_urlsafe(32)
_bearer_scheme = HTTPBearer(auto_error=False)


class AuthUser(BaseModel):
    """Authenticated control-plane principal."""

    actor: str
    role: Role


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def get_auth_secret() -> str:
    return os.environ.get("HMG_AUTH_SECRET") or _EPHEMERAL_SECRET


def get_owner_pin() -> str:
    return os.environ.get("HMG_OWNER_PIN", DEFAULT_OWNER_PIN)


def get_analyst_user() -> str:
    return os.environ.get("HMG_ANALYST_USER", DEFAULT_ANALYST_USER)


def get_analyst_password() -> str:
    return os.environ.get("HMG_ANALYST_PASSWORD", DEFAULT_ANALYST_PASSWORD)


def get_ingest_key() -> str:
    return os.environ.get("HMG_INGEST_KEY", DEFAULT_INGEST_KEY)


def get_token_ttl_seconds() -> int:
    raw = os.environ.get("HMG_TOKEN_TTL_SECONDS", str(DEFAULT_TOKEN_TTL_SECONDS))
    return max(60, int(raw))


def is_dev_defaults_allowed() -> bool:
    return os.environ.get("HMG_ALLOW_DEV_DEFAULTS", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def validate_security_config() -> None:
    """Refuse startup if required secrets are missing, weak, or auth is disabled."""
    if is_dev_defaults_allowed():
        return

    issues: list[str] = []
    if is_auth_disabled():
        issues.append("HMG_AUTH_DISABLED must not be enabled in production")

    auth_secret = os.environ.get("HMG_AUTH_SECRET", "")
    if not auth_secret or len(auth_secret) < 16:
        issues.append("HMG_AUTH_SECRET (must be at least 16 characters)")

    owner_pin = os.environ.get("HMG_OWNER_PIN", "")
    analyst_password = os.environ.get("HMG_ANALYST_PASSWORD", "")
    ingest_key = os.environ.get("HMG_INGEST_KEY", "")

    if not owner_pin or owner_pin == DEFAULT_OWNER_PIN or len(owner_pin) < 6:
        issues.append("HMG_OWNER_PIN (must be non-default and at least 6 characters)")
    if (
        not analyst_password
        or analyst_password == DEFAULT_ANALYST_PASSWORD
        or len(analyst_password) < 12
    ):
        issues.append("HMG_ANALYST_PASSWORD (must be non-default and at least 12 characters)")
    if not ingest_key or ingest_key == DEFAULT_INGEST_KEY or len(ingest_key) < 12:
        issues.append("HMG_INGEST_KEY (must be non-default and at least 12 characters)")

    if issues:
        raise RuntimeError(
            "Refusing to start with invalid or default security config: "
            + ", ".join(issues)
            + ". Set strong environment variables or set HMG_ALLOW_DEV_DEFAULTS=1 for local dev/tests."
        )


def is_auth_disabled() -> bool:
    return os.environ.get("HMG_AUTH_DISABLED", "false").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _sign(signing_input: bytes) -> str:
    digest = hmac.new(
        get_auth_secret().encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).digest()
    return _b64url_encode(digest)


def create_token(
    actor: str,
    role: Role,
    ttl_seconds: int | None = None,
) -> str:
    """Create a compact HS256-signed bearer token using Python stdlib."""
    now = int(time.time())
    ttl = ttl_seconds if ttl_seconds is not None else get_token_ttl_seconds()
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": actor,
        "role": role,
        "iat": now,
        "exp": now + ttl,
    }
    header_b64 = _b64url_encode(
        json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = _sign(signing_input)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def verify_token(token: str) -> dict[str, Any]:
    """Validate signature, structure, and expiration of an HS256 token."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed token")

    header_b64, payload_b64, sig_b64 = parts
    try:
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("Malformed token") from exc
    expected_sig = _sign(signing_input)
    if not hmac.compare_digest(sig_b64.encode("utf-8"), expected_sig.encode("utf-8")):
        raise ValueError("Invalid token signature")

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid token encoding") from exc

    if header.get("alg") != "HS256":
        raise ValueError("Unsupported token algorithm")

    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= int(time.time()):
        raise ValueError("Token expired")

    role = payload.get("role")
    actor = payload.get("sub")
    if role not in ("owner", "analyst") or not isinstance(actor, str) or not actor:
        raise ValueError("Invalid token claims")

    return {"actor": actor, "role": role, "exp": exp}


def authenticate_credentials(
    pin: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> AuthUser | None:
    """Authenticate either an owner PIN or an analyst username/password."""
    if pin is not None and pin != "":
        if hmac.compare_digest(pin.encode("utf-8"), get_owner_pin().encode("utf-8")):
            return AuthUser(actor="owner:clinic-staff", role="owner")
        return None

    if username is not None and password is not None:
        user_ok = hmac.compare_digest(
            username.encode("utf-8"), get_analyst_user().encode("utf-8")
        )
        pass_ok = hmac.compare_digest(
            password.encode("utf-8"), get_analyst_password().encode("utf-8")
        )
        if user_ok and pass_ok:
            return AuthUser(actor=f"analyst:{username}", role="analyst")
        return None

    return None


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> AuthUser:
    """FastAPI dependency returning the authenticated user or raising 401."""
    if is_auth_disabled():
        return AuthUser(actor="analyst:auth-disabled", role="analyst")

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = verify_token(credentials.credentials)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    return AuthUser(actor=claims["actor"], role=claims["role"])


def require_operator(user: AuthUser = Depends(get_current_user)) -> AuthUser:
    """Allow both owner and analyst roles."""
    if user.role not in ("owner", "analyst"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Owner or analyst role required",
        )
    return user


# Backwards-compatible alias for any external callers/tests.
require_owner = require_operator


def require_analyst(user: AuthUser = Depends(get_current_user)) -> AuthUser:
    """Allow only the analyst role."""
    if user.role != "analyst":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst role required",
        )
    return user


def verify_ingest_key(
    x_hmg_ingest_key: str | None = Header(default=None, alias="X-HMG-Ingest-Key"),
) -> str:
    """Protect event ingestion with the internal X-HMG-Ingest-Key header."""
    if is_auth_disabled():
        return "system:honeypot"

    expected = get_ingest_key()
    if x_hmg_ingest_key is None or not hmac.compare_digest(
        x_hmg_ingest_key.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-HMG-Ingest-Key header",
        )
    return "system:honeypot"
