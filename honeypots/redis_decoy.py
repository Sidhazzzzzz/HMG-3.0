"""Lightweight async Redis deception listener (RESP & inline commands)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from backend.models import HoneypotEventIn
from honeypots import common

logger = logging.getLogger("hmg.honeypots.redis")

DEFAULT_REDIS_PORT = 6379
READ_TIMEOUT_SECONDS = 3.0
MAX_READ_BYTES = 4096

FAKE_REDIS_INFO = (
    "# Server\r\n"
    "redis_version:7.2.4\r\n"
    "redis_mode:standalone\r\n"
    "os:Linux 5.15.0-107-generic x86_64\r\n"
    "tcp_port:6379\r\n"
    "# Clients\r\n"
    "connected_clients:3\r\n"
    "# Memory\r\n"
    "used_memory_human:1.42M\r\n"
    "# Keyspace\r\n"
    "db0:keys=142,expires=12,avg_ttl=3600000\r\n"
)


def _format_bulk_string(text: str) -> bytes:
    encoded = text.encode("utf-8")
    return f"${len(encoded)}\r\n".encode("ascii") + encoded + b"\r\n"


def parse_redis_command(raw: bytes) -> list[str]:
    """Parse a single RESP array command or inline text command into tokens."""
    if not raw:
        return []

    if raw.startswith(b"*"):
        lines = raw.split(b"\r\n")
        try:
            count = int(lines[0][1:].decode("ascii"))
        except (ValueError, IndexError, UnicodeDecodeError):
            return []
        tokens: list[str] = []
        idx = 1
        while idx < len(lines) and len(tokens) < count:
            header = lines[idx]
            if header.startswith(b"$"):
                idx += 1
                if idx < len(lines):
                    tokens.append(lines[idx].decode("utf-8", errors="replace"))
            idx += 1
        return tokens

    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return []
    return text.split()


def handle_redis_tokens(tokens: list[str]) -> tuple[bytes, dict[str, Any], bool]:
    """Build a fake Redis response and redacted telemetry details.

    Returns ``(response_bytes, event_details, should_close)``.
    """
    if not tokens:
        return b"", {"command": ""}, False

    cmd = tokens[0].upper()
    args = tokens[1:]

    if cmd == "PING":
        return b"+PONG\r\n", {"command": "PING", "args": args[:2]}, False

    if cmd == "AUTH":
        details: dict[str, Any] = {"command": "AUTH"}
        if len(args) >= 2:
            details["username"] = args[0]
            pw = args[1]
        elif len(args) == 1:
            pw = args[0]
        else:
            pw = ""
        details["password_redacted"] = True
        details["password_length"] = len(pw)
        return b"-ERR invalid password\r\n", details, False

    if cmd == "INFO":
        return _format_bulk_string(FAKE_REDIS_INFO), {"command": "INFO"}, False

    if cmd == "KEYS":
        pattern = args[0] if args else "*"
        return b"*0\r\n", {"command": "KEYS", "pattern": pattern}, False

    if cmd == "CONFIG":
        sub = args[0].upper() if args else ""
        return (
            b"-ERR unknown or disabled command 'CONFIG'\r\n",
            {"command": f"CONFIG {sub}".strip()},
            False,
        )

    if cmd == "QUIT":
        return b"+OK\r\n", {"command": "QUIT"}, True

    return (
        f"-ERR unknown command '{tokens[0]}'\r\n".encode("utf-8", errors="replace"),
        {"command": cmd, "args": args[:4]},
        False,
    )


async def start_redis_decoy(
    host: str | None = None,
    port: int | None = None,
) -> asyncio.Server:
    """Create and start the async TCP Redis decoy server."""
    bind_host = host or common.get_bind_host("HMG_REDIS_HOST")
    bind_port = (
        port
        if port is not None
        else common.get_bind_port("HMG_REDIS_PORT", DEFAULT_REDIS_PORT)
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
            while True:
                try:
                    data = await asyncio.wait_for(
                        reader.read(MAX_READ_BYTES),
                        timeout=READ_TIMEOUT_SECONDS,
                    )
                except asyncio.TimeoutError:
                    break
                if not data:
                    break

                # Support multiple pipelined/sequential commands in one buffer or turn.
                tokens = parse_redis_command(data)
                if not tokens:
                    break

                resp_bytes, details, should_close = handle_redis_tokens(tokens)
                logger.info(
                    "Redis probe from %s:%s cmd=%s",
                    source_ip,
                    source_port,
                    details.get("command"),
                )
                event = HoneypotEventIn(
                    source_ip=source_ip,
                    source_port=source_port,
                    target_ip=bind_host,
                    target_port=target_port,
                    protocol="tcp",
                    honeypot_service="redis_decoy",
                    event_type="redis_probe",
                    severity="critical" if details.get("command") == "AUTH" else "high",
                    details=details,
                )
                await common.emit_event(event)

                if resp_bytes:
                    writer.write(resp_bytes)
                    await writer.drain()
                if should_close:
                    break
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    server = await asyncio.start_server(handle_connection, bind_host, bind_port)
    logger.info("Starting Redis decoy on %s:%s", bind_host, bind_port)
    return server


async def run_redis_decoy(
    host: str | None = None,
    port: int | None = None,
) -> None:
    """Run the Redis decoy until cancelled."""
    server = await start_redis_decoy(host=host, port=port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(run_redis_decoy())
    except KeyboardInterrupt:
        pass
