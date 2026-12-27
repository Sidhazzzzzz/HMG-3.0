"""Async SMB/TCP deception listener extracting share names and ASCII banners."""

from __future__ import annotations

import asyncio
import logging
import re

from backend.models import HoneypotEventIn
from honeypots import common

logger = logging.getLogger("hmg.honeypots.smb")

DEFAULT_SMB_PORT = 4450
MAX_READ_BYTES = 4096
READ_TIMEOUT_SECONDS = 2.0

KNOWN_SHARES = ("IPC$", "ADMIN$", "Billing", "C$", "NETLOGON", "SYSVOL")
ASCII_RE = re.compile(rb"[ -~]{3,}")
UTF16_RE = re.compile(rb"(?:[ -~]\x00){3,}")
UNC_SHARE_RE = re.compile(r"\\\\[A-Za-z0-9._-]+\\([A-Za-z0-9._$-]+)")


def extract_smb_indicators(data: bytes) -> tuple[str, list[str]]:
    """Extract protocol label and recognized SMB share names (no raw strings)."""
    if b"\xfeSMB" in data:
        protocol = "SMB2"
    elif b"\xffSMB" in data:
        protocol = "SMB1"
    else:
        protocol = "TCP"

    strings: list[str] = []
    for match in ASCII_RE.findall(data):
        text = match.decode("ascii", errors="ignore").strip()
        if text:
            strings.append(text)
    for match in UTF16_RE.findall(data):
        text = match.decode("utf-16-le", errors="ignore").strip()
        if text:
            strings.append(text)

    shares: list[str] = []
    seen_shares: set[str] = set()
    known_lower = {k.lower(): k for k in KNOWN_SHARES}

    for text in strings:
        for share_match in UNC_SHARE_RE.findall(text):
            canonical = known_lower.get(share_match.lower())
            if canonical and canonical not in seen_shares:
                seen_shares.add(canonical)
                shares.append(canonical)
        for known in KNOWN_SHARES:
            if known.lower() in text.lower() and known not in seen_shares:
                seen_shares.add(known)
                shares.append(known)

    return protocol, shares[:20]


async def start_smb_decoy(
    host: str | None = None,
    port: int | None = None,
) -> asyncio.Server:
    """Create and start the async TCP SMB decoy server."""
    bind_host = host or common.get_bind_host("HMG_SMB_HOST")
    bind_port = (
        port
        if port is not None
        else common.get_bind_port("HMG_SMB_PORT", DEFAULT_SMB_PORT)
    )

    async def handle_connection(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername")
        source_ip = str(peer[0]) if peer else "unknown"
        source_port = int(peer[1]) if peer else None
        actual_sock = writer.get_extra_info("sockname")
        target_port = int(actual_sock[1]) if actual_sock else bind_port

        try:
            try:
                data = await asyncio.wait_for(
                    reader.read(MAX_READ_BYTES),
                    timeout=READ_TIMEOUT_SECONDS,
                )
            except (asyncio.TimeoutError, ConnectionResetError, OSError):
                data = b""

            if not data:
                logger.info(
                    "SMB connect-only probe from %s:%s bytes=0",
                    source_ip,
                    source_port,
                )
                event = HoneypotEventIn(
                    source_ip=source_ip,
                    source_port=source_port,
                    target_ip=bind_host,
                    target_port=target_port,
                    protocol="tcp",
                    honeypot_service="smb_decoy",
                    event_type="connect_only",
                    severity="low",
                    details={
                        "protocol": "TCP",
                        "bytes_received": 0,
                        "shares": [],
                    },
                )
                await common.emit_event(event)
                return

            protocol_label, shares = extract_smb_indicators(data)
            logger.info(
                "SMB probe from %s:%s protocol=%s bytes=%d shares=%s",
                source_ip,
                source_port,
                protocol_label,
                len(data),
                shares,
            )

            event = HoneypotEventIn(
                source_ip=source_ip,
                source_port=source_port,
                target_ip=bind_host,
                target_port=target_port,
                protocol="tcp",
                honeypot_service="smb_decoy",
                event_type="smb_probe",
                severity="critical" if shares else "high",
                details={
                    "protocol": protocol_label,
                    "bytes_received": len(data),
                    "shares": shares,
                },
            )
            await common.emit_event(event)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    server = await asyncio.start_server(handle_connection, bind_host, bind_port)
    logger.info("Starting SMB decoy on %s:%s", bind_host, bind_port)
    return server


async def run_smb_decoy(
    host: str | None = None,
    port: int | None = None,
) -> None:
    """Run the SMB decoy until cancelled."""
    server = await start_smb_decoy(host=host, port=port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(run_smb_decoy())
    except KeyboardInterrupt:
        pass
