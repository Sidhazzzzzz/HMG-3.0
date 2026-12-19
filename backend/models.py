"""Pydantic v2 models for HMG 3.0 (Automated Honeypot Microsegmentation Gateway)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

GatewayStatus = Literal[
    "pending_approval",
    "auto_quarantined",
    "quarantined",
    "dismissed",
    "released",
]

QuarantineStatus = Literal[
    "auto_quarantined",
    "quarantined",
    "released",
]


def utc_now_iso() -> str:
    """Return the current UTC time formatted as an ISO 8601 UTC string."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_utc_iso(value: str | datetime) -> str:
    """Validate and normalize a timestamp into ISO 8601 UTC ('Z') format."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
    else:
        raise TypeError("Timestamp must be an ISO 8601 string or datetime")

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


class HoneypotEventIn(BaseModel):
    """Inbound telemetry event emitted by a honeypot sensor."""

    source_ip: str = Field(..., min_length=1)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    target_ip: str = Field(default="10.10.10.1", min_length=1)
    target_port: int = Field(..., ge=1, le=65535)
    protocol: str = Field(default="tcp", min_length=1)
    honeypot_service: str = Field(..., min_length=1)
    event_type: str = Field(default="connection", min_length=1)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)

    @field_validator("timestamp", mode="before")
    @classmethod
    def _validate_timestamp(cls, value: str | datetime) -> str:
        return normalize_utc_iso(value)


class EventRecord(BaseModel):
    """Persisted honeypot event row."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: str
    source_ip: str
    source_port: int | None = None
    target_ip: str
    target_port: int
    protocol: str = "tcp"
    honeypot_service: str
    event_type: str = "connection"
    severity: str = "high"
    details: dict[str, Any] = Field(default_factory=dict)
    incident_id: int | None = None

    @field_validator("timestamp", mode="before")
    @classmethod
    def _validate_timestamp(cls, value: str | datetime) -> str:
        return normalize_utc_iso(value)


class IncidentRecord(BaseModel):
    """Persisted security incident tracking a suspicious source IP."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    source_ip: str
    status: GatewayStatus
    severity: str = "high"
    reason: str = ""
    event_count: int = 1
    first_seen: str
    last_seen: str
    decided_by: str | None = None
    decided_at: str | None = None

    @field_validator("first_seen", "last_seen", mode="before")
    @classmethod
    def _validate_required_timestamps(cls, value: str | datetime) -> str:
        return normalize_utc_iso(value)

    @field_validator("decided_at", mode="before")
    @classmethod
    def _validate_optional_timestamp(cls, value: str | datetime | None) -> str | None:
        if value is None:
            return None
        return normalize_utc_iso(value)


class QuarantineRecord(BaseModel):
    """Persisted microsegmentation quarantine enforcement record."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int | None = None
    ip_address: str
    status: QuarantineStatus
    rule_handle: str | None = None
    reason: str = ""
    created_at: str
    created_by: str = "system"
    released_at: str | None = None
    released_by: str | None = None

    @field_validator("created_at", mode="before")
    @classmethod
    def _validate_created_at(cls, value: str | datetime) -> str:
        return normalize_utc_iso(value)

    @field_validator("released_at", mode="before")
    @classmethod
    def _validate_released_at(cls, value: str | datetime | None) -> str | None:
        if value is None:
            return None
        return normalize_utc_iso(value)


class AuditRecord(BaseModel):
    """Immutable hash-chained audit log entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: str
    actor: str
    action: str
    payload_json: str
    prev_hash: str
    curr_hash: str

    @field_validator("timestamp", mode="before")
    @classmethod
    def _validate_timestamp(cls, value: str | datetime) -> str:
        return normalize_utc_iso(value)


class AuditVerifyResult(BaseModel):
    """Result of verifying the append-only audit log hash chain."""

    valid: bool
    checked_records: int = Field(ge=0)
    broken_at_id: int | None = None


class SettingsUpdate(BaseModel):
    """Partial update payload for gateway configuration settings."""

    auto_quarantine: bool | None = None
    quarantine_threshold: int | None = Field(default=None, ge=1)
    honeypot_bind_ip: str | None = None
    protected_subnets: list[str] | None = None
    allowlist_ips: list[str] | None = None
