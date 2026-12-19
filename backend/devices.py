"""Friendly device naming and best-effort ARP/neighbor MAC lookup."""

from __future__ import annotations

import re
import subprocess

DEFAULT_FRIENDLY_NAMES: dict[str, str] = {
    "10.10.10.1": "LAN Gateway",
    "10.10.10.20": "Front Desk PC",
    "10.10.20.1": "Protected Zone Gateway",
    "10.10.20.50": "Clinic Billing Server",
}

_LLADDR_RE = re.compile(r"\blladdr\s+([0-9a-fA-F:]{17})\b")


def lookup_mac_address(ip: str) -> str | None:
    """Best-effort neighbor table MAC lookup; never raises on failure."""
    try:
        proc = subprocess.run(
            ["ip", "neigh", "show", ip],
            capture_output=True,
            text=True,
            timeout=1.0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        match = _LLADDR_RE.search(proc.stdout)
        return match.group(1).lower() if match else None
    except Exception:
        return None


def resolve_friendly_name(
    ip: str,
    custom_names: dict[str, str] | None = None,
) -> str:
    """Resolve an IPv4 address into a plain-English device name."""
    if custom_names and ip in custom_names:
        return custom_names[ip]
    if ip in DEFAULT_FRIENDLY_NAMES:
        return DEFAULT_FRIENDLY_NAMES[ip]
    return f"Unknown Device ({ip})"
