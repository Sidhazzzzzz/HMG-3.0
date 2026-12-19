"""Strict IPv4 validation and kernel-native nftables set containment."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import subprocess
import time
from typing import Any

logger = logging.getLogger("hmg.containment")

LAN_SUBNET = ipaddress.IPv4Network("10.10.10.0/24")
PROTECTED_SERVER_IP = "10.10.20.50"
FORBIDDEN_IPS = frozenset({"10.10.10.1", "10.10.20.1", PROTECTED_SERVER_IP})
NFT_TABLE_FAMILY = "inet"
NFT_TABLE_NAME = "hmg_guard"
NFT_SET_NAME = "quarantined_ips"
NFT_CHAIN_NAME = "forward"
DEFAULT_TIMEOUT_SECONDS = 3600

_DRY_RUN_SET: dict[str, dict[str, Any]] = {}

_SET_BLOCK_RE = re.compile(
    r"set\s+quarantined_ips\s*\{(.*?)\n\s*\}",
    re.DOTALL,
)
_ELEMENTS_BLOCK_RE = re.compile(
    r"elements\s*=\s*\{([^}]*)\}",
    re.DOTALL,
)
_ELEMENT_ENTRY_RE = re.compile(
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)"
    r"(?:\s+timeout\s+(?P<timeout>[0-9a-zA-Z]+))?"
    r"(?:\s+expires\s+(?P<expires>[0-9a-zA-Z]+))?"
)


def is_dry_run(dry_run: bool | None = None) -> bool:
    """Determine whether nftables calls should run in in-memory dry-run mode."""
    if dry_run is not None:
        return dry_run
    return os.environ.get("HMG_NFT_DRY_RUN", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def reset_dry_run_rules() -> None:
    """Clear in-memory dry-run nftables set state (intended for tests)."""
    _DRY_RUN_SET.clear()


def _prune_expired_dry_run() -> None:
    now = time.time()
    expired = [ip for ip, meta in _DRY_RUN_SET.items() if meta["expires_at"] <= now]
    for ip in expired:
        _DRY_RUN_SET.pop(ip, None)


def _format_duration(seconds: int) -> str:
    remaining = max(0, int(seconds))
    hours, rem = divmod(remaining, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if secs or not parts:
        parts.append(f"{secs}s")
    return "".join(parts)


def validate_target_ip(ip: str) -> str:
    """Validate that ``ip`` is a safe LAN host IPv4 address inside 10.10.10.0/24.

    Explicitly rejects gateway/infrastructure and protected server IPs
    (``10.10.10.1``, ``10.10.20.1``, ``10.10.20.50``) as well as any
    non-IPv4 or out-of-subnet input.
    """
    if not isinstance(ip, str) or not ip or ip != ip.strip():
        raise ValueError(f"Invalid IPv4 address: {ip!r}")

    try:
        addr = ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {ip!r}") from exc

    normalized = str(addr)
    if normalized != ip:
        raise ValueError(f"Non-canonical IPv4 address rejected: {ip!r}")

    if addr not in LAN_SUBNET:
        raise ValueError(
            f"IP {normalized} is outside allowed LAN subnet {LAN_SUBNET}"
        )

    if normalized in FORBIDDEN_IPS:
        raise ValueError(
            f"IP {normalized} is a protected gateway/server address and cannot be quarantined"
        )

    return normalized


def parse_nft_set_elements(table_output: str) -> list[dict[str, Any]]:
    """Parse active elements and timeouts from ``nft list table inet hmg_guard``."""
    set_match = _SET_BLOCK_RE.search(table_output)
    search_scope = set_match.group(1) if set_match else table_output
    elements_match = _ELEMENTS_BLOCK_RE.search(search_scope)
    if not elements_match:
        return []

    raw_elements = elements_match.group(1)
    parsed: list[dict[str, Any]] = []
    for entry in raw_elements.split(","):
        cleaned = entry.strip()
        if not cleaned:
            continue
        match = _ELEMENT_ENTRY_RE.search(cleaned)
        if not match:
            continue
        ip = match.group("ip")
        timeout = match.group("timeout")
        expires = match.group("expires")
        parsed.append(
            {
                "ip": ip,
                "timeout": timeout,
                "expires": expires,
                "set": NFT_SET_NAME,
                "comment": f"hmg_quarantine_{ip}",
                "raw": cleaned,
            }
        )
    return parsed


def list_table_ruleset(dry_run: bool | None = None) -> str:
    """Return live output of ``nft list table inet hmg_guard``."""
    if is_dry_run(dry_run):
        _prune_expired_dry_run()
        now = time.time()
        formatted_entries: list[str] = []
        for ip in sorted(_DRY_RUN_SET):
            meta = _DRY_RUN_SET[ip]
            timeout_str = _format_duration(meta["timeout_seconds"])
            expires_str = _format_duration(int(meta["expires_at"] - now))
            formatted_entries.append(
                f"{ip} timeout {timeout_str} expires {expires_str}"
            )
        elements_line = ""
        if formatted_entries:
            elements_line = f"\n\t\telements = {{ {', '.join(formatted_entries)} }}"
        return (
            f"table {NFT_TABLE_FAMILY} {NFT_TABLE_NAME} {{\n"
            f"\tset {NFT_SET_NAME} {{\n"
            "\t\ttype ipv4_addr\n"
            "\t\tflags timeout\n"
            f"\t\ttimeout 1h{elements_line}\n"
            "\t}\n"
            f"\tchain {NFT_CHAIN_NAME} {{\n"
            "\t\ttype filter hook forward priority filter; policy accept;\n"
            f"\t\tip saddr @{NFT_SET_NAME} ip daddr {PROTECTED_SERVER_IP} drop\n"
            "\t}\n"
            "}"
        )

    cmd = [
        "sudo",
        "-n",
        "nft",
        "list",
        "table",
        NFT_TABLE_FAMILY,
        NFT_TABLE_NAME,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return proc.stdout


def get_active_rules(dry_run: bool | None = None) -> list[dict[str, Any]]:
    """Return active quarantined IP entries inside ``inet hmg_guard quarantined_ips``."""
    table_output = list_table_ruleset(dry_run=dry_run)
    return parse_nft_set_elements(table_output)


def quarantine_ip(
    ip: str,
    reason: str = "",
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    ttl_seconds: int | None = None,
    dry_run: bool | None = None,
) -> dict[str, Any]:
    """Add ``ip`` to ``inet hmg_guard quarantined_ips`` with an atomic kernel timeout."""
    validated_ip = validate_target_ip(ip)
    effective_timeout = int(ttl_seconds if ttl_seconds is not None else timeout_seconds)
    if effective_timeout < 1:
        raise ValueError("timeout_seconds must be at least 1")

    use_dry_run = is_dry_run(dry_run)

    if use_dry_run:
        _prune_expired_dry_run()
        if validated_ip in _DRY_RUN_SET:
            existing = _DRY_RUN_SET[validated_ip]
            logger.info("[DRY-RUN] IP %s already in %s", validated_ip, NFT_SET_NAME)
            return {
                "ip": validated_ip,
                "action": "already_quarantined",
                "set": NFT_SET_NAME,
                "timeout_seconds": existing["timeout_seconds"],
                "reason": reason,
                "dry_run": True,
            }

        _DRY_RUN_SET[validated_ip] = {
            "ip": validated_ip,
            "timeout_seconds": effective_timeout,
            "expires_at": time.time() + effective_timeout,
            "reason": reason,
        }
        logger.info(
            "[DRY-RUN] Added %s timeout %ss to %s",
            validated_ip,
            effective_timeout,
            NFT_SET_NAME,
        )
        return {
            "ip": validated_ip,
            "action": "quarantined",
            "set": NFT_SET_NAME,
            "timeout_seconds": effective_timeout,
            "reason": reason,
            "dry_run": True,
        }

    cmd = [
        "sudo",
        "-n",
        "nft",
        "add",
        "element",
        NFT_TABLE_FAMILY,
        NFT_TABLE_NAME,
        NFT_SET_NAME,
        "{",
        validated_ip,
        "timeout",
        f"{effective_timeout}s",
        "}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        stderr = (proc.stderr or "").lower()
        if "file exists" in stderr or "already exists" in stderr:
            logger.info("IP %s already present in %s", validated_ip, NFT_SET_NAME)
            return {
                "ip": validated_ip,
                "action": "already_quarantined",
                "set": NFT_SET_NAME,
                "timeout_seconds": effective_timeout,
                "reason": reason,
                "dry_run": False,
            }
        raise subprocess.CalledProcessError(
            proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
        )

    logger.info(
        "Added %s timeout %ss to %s %s.%s",
        validated_ip,
        effective_timeout,
        NFT_TABLE_FAMILY,
        NFT_TABLE_NAME,
        NFT_SET_NAME,
    )
    return {
        "ip": validated_ip,
        "action": "quarantined",
        "set": NFT_SET_NAME,
        "timeout_seconds": effective_timeout,
        "reason": reason,
        "dry_run": False,
    }


def release_ip(ip: str, dry_run: bool | None = None) -> dict[str, Any]:
    """Remove ``ip`` from ``inet hmg_guard quarantined_ips``."""
    validated_ip = validate_target_ip(ip)
    use_dry_run = is_dry_run(dry_run)

    if use_dry_run:
        _prune_expired_dry_run()
        existed = _DRY_RUN_SET.pop(validated_ip, None) is not None
        logger.info(
            "[DRY-RUN] Released %s from %s (removed=%s)",
            validated_ip,
            NFT_SET_NAME,
            existed,
        )
        return {
            "ip": validated_ip,
            "action": "released",
            "set": NFT_SET_NAME,
            "removed": existed,
            "dry_run": True,
        }

    cmd = [
        "sudo",
        "-n",
        "nft",
        "delete",
        "element",
        NFT_TABLE_FAMILY,
        NFT_TABLE_NAME,
        NFT_SET_NAME,
        "{",
        validated_ip,
        "}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        stderr = (proc.stderr or "").lower()
        if (
            "no such file or directory" in stderr
            or "does not exist" in stderr
            or "could not process rule" in stderr
        ):
            logger.info("IP %s was not present in %s", validated_ip, NFT_SET_NAME)
            return {
                "ip": validated_ip,
                "action": "released",
                "set": NFT_SET_NAME,
                "removed": False,
                "dry_run": False,
            }
        raise subprocess.CalledProcessError(
            proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
        )

    logger.info(
        "Deleted %s from %s %s.%s",
        validated_ip,
        NFT_TABLE_FAMILY,
        NFT_TABLE_NAME,
        NFT_SET_NAME,
    )
    return {
        "ip": validated_ip,
        "action": "released",
        "set": NFT_SET_NAME,
        "removed": True,
        "dry_run": False,
    }
