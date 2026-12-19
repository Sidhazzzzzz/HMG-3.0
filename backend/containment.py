"""Strict IPv4 validation and nftables microsegmentation containment."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import subprocess
from typing import Any

logger = logging.getLogger("hmg.containment")

LAN_SUBNET = ipaddress.IPv4Network("10.10.10.0/24")
PROTECTED_SERVER_IP = "10.10.20.50"
FORBIDDEN_IPS = frozenset({"10.10.10.1", "10.10.20.1", PROTECTED_SERVER_IP})
NFT_TABLE_FAMILY = "inet"
NFT_TABLE_NAME = "hmg_guard"
NFT_CHAIN_NAME = "forward"

_DRY_RUN_RULES: list[dict[str, Any]] = []
_DRY_RUN_NEXT_HANDLE = 1

_HANDLE_RE = re.compile(r"#\s*handle\s+(\d+)\s*$")
_SADDR_RE = re.compile(r"\bip\s+saddr\s+(\d+\.\d+\.\d+\.\d+)\b")
_COMMENT_RE = re.compile(r'comment\s+"([^"]+)"')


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
    """Clear in-memory dry-run nftables state (intended for tests)."""
    global _DRY_RUN_NEXT_HANDLE
    _DRY_RUN_RULES.clear()
    _DRY_RUN_NEXT_HANDLE = 1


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


def parse_nft_chain_output(output: str) -> list[dict[str, Any]]:
    """Parse ``nft -a list chain inet hmg_guard forward`` stdout into rule dicts."""
    rules: list[dict[str, Any]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if "handle" not in line or "ip saddr" not in line:
            continue
        handle_match = _HANDLE_RE.search(line)
        if not handle_match:
            continue
        saddr_match = _SADDR_RE.search(line)
        comment_match = _COMMENT_RE.search(line)
        rules.append(
            {
                "handle": int(handle_match.group(1)),
                "raw": line,
                "ip": saddr_match.group(1) if saddr_match else None,
                "comment": comment_match.group(1) if comment_match else None,
            }
        )
    return rules


def get_active_rules(dry_run: bool | None = None) -> list[dict[str, Any]]:
    """Return active firewall rules in ``inet hmg_guard forward``."""
    if is_dry_run(dry_run):
        return [dict(rule) for rule in _DRY_RUN_RULES]

    cmd = [
        "sudo",
        "-n",
        "nft",
        "-a",
        "list",
        "chain",
        NFT_TABLE_FAMILY,
        NFT_TABLE_NAME,
        NFT_CHAIN_NAME,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return parse_nft_chain_output(proc.stdout)


def quarantine_ip(
    ip: str,
    reason: str = "",
    ttl_seconds: int = 3600,
    dry_run: bool | None = None,
) -> dict[str, Any]:
    """Block ``ip`` from reaching ``10.10.20.50`` via nftables (idempotent)."""
    global _DRY_RUN_NEXT_HANDLE
    validated_ip = validate_target_ip(ip)
    comment = f"hmg_quarantine_{validated_ip}"
    use_dry_run = is_dry_run(dry_run)

    existing_rules = get_active_rules(dry_run=use_dry_run)
    for rule in existing_rules:
        if rule.get("comment") == comment or rule.get("ip") == validated_ip:
            logger.info("IP %s already quarantined (handle=%s)", validated_ip, rule.get("handle"))
            return {
                "ip": validated_ip,
                "action": "already_quarantined",
                "handle": rule.get("handle"),
                "comment": comment,
                "reason": reason,
                "ttl_seconds": ttl_seconds,
                "dry_run": use_dry_run,
            }

    if use_dry_run:
        handle = _DRY_RUN_NEXT_HANDLE
        _DRY_RUN_NEXT_HANDLE += 1
        raw = (
            f"ip saddr {validated_ip} ip daddr {PROTECTED_SERVER_IP} "
            f'drop comment "{comment}" # handle {handle}'
        )
        _DRY_RUN_RULES.append(
            {
                "handle": handle,
                "raw": raw,
                "ip": validated_ip,
                "comment": comment,
                "reason": reason,
                "ttl_seconds": ttl_seconds,
            }
        )
        logger.info("[DRY-RUN] Quarantined %s (handle=%s)", validated_ip, handle)
        return {
            "ip": validated_ip,
            "action": "quarantined",
            "handle": handle,
            "comment": comment,
            "reason": reason,
            "ttl_seconds": ttl_seconds,
            "dry_run": True,
        }

    cmd = [
        "sudo",
        "-n",
        "nft",
        "add",
        "rule",
        NFT_TABLE_FAMILY,
        NFT_TABLE_NAME,
        NFT_CHAIN_NAME,
        "ip",
        "saddr",
        validated_ip,
        "ip",
        "daddr",
        PROTECTED_SERVER_IP,
        "drop",
        "comment",
        comment,
    ]
    subprocess.run(cmd, capture_output=True, text=True, check=True)

    handle: int | None = None
    for rule in get_active_rules(dry_run=False):
        if rule.get("comment") == comment:
            handle = rule.get("handle")
            break

    logger.info("Quarantined %s via nftables (handle=%s)", validated_ip, handle)
    return {
        "ip": validated_ip,
        "action": "quarantined",
        "handle": handle,
        "comment": comment,
        "reason": reason,
        "ttl_seconds": ttl_seconds,
        "dry_run": False,
    }


def release_ip(ip: str, dry_run: bool | None = None) -> dict[str, Any]:
    """Remove all quarantine nftables rules matching ``ip``."""
    validated_ip = validate_target_ip(ip)
    comment = f"hmg_quarantine_{validated_ip}"
    use_dry_run = is_dry_run(dry_run)

    active_rules = get_active_rules(dry_run=use_dry_run)
    matching = [
        rule
        for rule in active_rules
        if rule.get("comment") == comment
    ]
    removed_handles: list[int] = []

    if use_dry_run:
        matching_handles = {int(rule["handle"]) for rule in matching}
        _DRY_RUN_RULES[:] = [
            rule for rule in _DRY_RUN_RULES if int(rule["handle"]) not in matching_handles
        ]
        removed_handles = sorted(matching_handles)
        logger.info("[DRY-RUN] Released %s (handles=%s)", validated_ip, removed_handles)
        return {
            "ip": validated_ip,
            "action": "released",
            "removed_handles": removed_handles,
            "dry_run": True,
        }

    for rule in matching:
        handle = int(rule["handle"])
        cmd = [
            "sudo",
            "-n",
            "nft",
            "delete",
            "rule",
            NFT_TABLE_FAMILY,
            NFT_TABLE_NAME,
            NFT_CHAIN_NAME,
            "handle",
            str(handle),
        ]
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        removed_handles.append(handle)

    logger.info("Released %s from nftables (handles=%s)", validated_ip, removed_handles)
    return {
        "ip": validated_ip,
        "action": "released",
        "removed_handles": removed_handles,
        "dry_run": False,
    }
