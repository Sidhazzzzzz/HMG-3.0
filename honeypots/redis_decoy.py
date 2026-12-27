"""Lightweight async Redis deception listener (RESP & inline commands)."""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

from backend.models import HoneypotEventIn
from honeypots import common

logger = logging.getLogger("hmg.honeypots.redis")

DEFAULT_REDIS_PORT = 6379
READ_TIMEOUT_SECONDS = 3.0
MAX_READ_BYTES = 4096
MAX_BUFFER_BYTES = 64 * 1024
MAX_RESP_ARRAY_LEN = 128

_HTTP_FIRST_LINE_RE = re.compile(
    rb"^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+\S+\s+HTTP/1\.[01]\r?$",
    re.IGNORECASE,
)
DESTRUCTIVE_VERBS = frozenset({"SLAVEOF", "REPLICAOF", "FLUSHALL", "FLUSHDB"})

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


def is_http_request(data: bytes) -> bool:
    """Return True only when the first line is a strict HTTP/1.x request line."""
    first_line = data.lstrip(b"\r\n").split(b"\n", 1)[0]
    return bool(_HTTP_FIRST_LINE_RE.match(first_line))


def parse_redis_commands(
    buffer: bytes,
    max_commands: int | None = None,
    flush_trailing: bool = False,
) -> tuple[list[list[str]], bytes]:
    """Incrementally parse pipelined RESP arrays and inline Redis commands.

    Returns ``(commands, remaining_buffer)``.
    """
    commands: list[list[str]] = []
    pos = 0
    total = len(buffer)

    while pos < total and (max_commands is None or len(commands) < max_commands):
        while pos < total and buffer[pos : pos + 1] in (b"\r", b"\n"):
            pos += 1
        if pos >= total:
            break

        if buffer[pos : pos + 1] == b"*":
            line_end = buffer.find(b"\r\n", pos)
            if line_end == -1:
                break
            try:
                count = int(buffer[pos + 1 : line_end].decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                return commands, b""
            if count < 0 or count > MAX_RESP_ARRAY_LEN:
                return commands, b""

            cur = line_end + 2
            tokens: list[str] = []
            incomplete = False
            for _ in range(count):
                hdr_end = buffer.find(b"\r\n", cur)
                if hdr_end == -1:
                    incomplete = True
                    break
                if buffer[cur : cur + 1] != b"$":
                    return commands, b""
                try:
                    length = int(buffer[cur + 1 : hdr_end].decode("ascii"))
                except (ValueError, UnicodeDecodeError):
                    return commands, b""
                if length < 0:
                    tokens.append("")
                    cur = hdr_end + 2
                    continue
                if length > MAX_READ_BYTES:
                    return commands, b""
                payload_start = hdr_end + 2
                payload_end = payload_start + length
                if payload_end + 2 > total:
                    incomplete = True
                    break
                tokens.append(buffer[payload_start:payload_end].decode("utf-8", errors="replace"))
                cur = payload_end + 2

            if incomplete:
                break
            if tokens:
                commands.append(tokens)
            pos = cur
        else:
            nl_end = buffer.find(b"\n", pos)
            if nl_end == -1:
                if flush_trailing:
                    line = buffer[pos:].rstrip(b"\r").decode("utf-8", errors="replace").strip()
                    pos = total
                    if line:
                        commands.append(line.split())
                break
            line = buffer[pos:nl_end].rstrip(b"\r").decode("utf-8", errors="replace").strip()
            pos = nl_end + 1
            if line:
                commands.append(line.split())

    return commands, buffer[pos:]


def parse_redis_command(raw: bytes) -> list[str]:
    """Parse a single RESP array command or inline text command into tokens."""
    cmds, _ = parse_redis_commands(raw, max_commands=1, flush_trailing=True)
    return cmds[0] if cmds else []


def handle_redis_tokens(tokens: list[str]) -> tuple[bytes, dict[str, Any], bool]:
    """Build a fake Redis response and metadata-only telemetry (no raw args).

    Returns ``(response_bytes, event_details, should_close)``.
    """
    if not tokens:
        return b"", {"command": "", "arg_count": 0}, False

    cmd = tokens[0].upper()[:32]
    args = tokens[1:]
    base_details: dict[str, Any] = {"command": cmd, "arg_count": len(args)}

    if cmd == "PING":
        return b"+PONG\r\n", base_details, False

    if cmd == "AUTH":
        pw = args[1] if len(args) >= 2 else (args[0] if len(args) == 1 else "")
        base_details["password_redacted"] = True
        base_details["password_length"] = len(pw)
        return b"-ERR invalid password\r\n", base_details, False

    if cmd == "INFO":
        return _format_bulk_string(FAKE_REDIS_INFO), base_details, False

    if cmd == "KEYS":
        return b"*0\r\n", base_details, False

    if cmd == "CONFIG":
        subcmd = args[0].upper()[:32] if args else ""
        if subcmd:
            base_details["subcommand"] = subcmd
        return (
            b"-ERR unknown or disabled command 'CONFIG'\r\n",
            base_details,
            False,
        )

    if cmd == "QUIT":
        return b"+OK\r\n", base_details, True

    return (
        f"-ERR unknown command '{cmd}'\r\n".encode("utf-8", errors="replace"),
        base_details,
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

        pending = b""
        received_any = False

        async def _emit_connect_only() -> None:
            logger.info(
                "Redis connect-only probe from %s:%s bytes=0",
                source_ip,
                source_port,
            )
            event = HoneypotEventIn(
                source_ip=source_ip,
                source_port=source_port,
                target_ip=bind_host,
                target_port=target_port,
                protocol="tcp",
                honeypot_service="redis_decoy",
                event_type="connect_only",
                severity="low",
                details={"bytes_received": 0},
            )
            await common.emit_event(event)

        async def _emit_http_probe(byte_count: int) -> None:
            logger.warning(
                "Dropped HTTP request on Redis decoy from %s:%s bytes=%d",
                source_ip,
                source_port,
                byte_count,
            )
            event = HoneypotEventIn(
                source_ip=source_ip,
                source_port=source_port,
                target_ip=bind_host,
                target_port=target_port,
                protocol="tcp",
                honeypot_service="redis_decoy",
                event_type="redis_http_probe",
                severity="low",
                details={"bytes_received": byte_count},
            )
            await common.emit_event(event)

        async def _dispatch_commands(cmds: list[list[str]]) -> bool:
            replies: list[bytes] = []
            should_close_after = False

            # Record/emit ALL parsed commands before writing replies so an
            # immediate client disconnect cannot drop trailing commands.
            for tokens in cmds:
                resp_bytes, details, should_close = handle_redis_tokens(tokens)
                cmd_name = str(details.get("command", ""))
                is_destructive = (
                    cmd_name in DESTRUCTIVE_VERBS
                    or (cmd_name == "CONFIG" and details.get("subcommand") == "SET")
                )
                is_critical = is_destructive or cmd_name == "AUTH"
                event_type = "redis_destructive" if is_destructive else "redis_probe"
                logger.info(
                    "Redis probe from %s:%s cmd=%s",
                    source_ip,
                    source_port,
                    cmd_name,
                )
                event = HoneypotEventIn(
                    source_ip=source_ip,
                    source_port=source_port,
                    target_ip=bind_host,
                    target_port=target_port,
                    protocol="tcp",
                    honeypot_service="redis_decoy",
                    event_type=event_type,
                    severity="critical" if is_critical else "high",
                    details=details,
                )
                await common.emit_event(event)
                if resp_bytes:
                    replies.append(resp_bytes)
                if should_close:
                    should_close_after = True
                    break

            for resp_bytes in replies:
                try:
                    writer.write(resp_bytes)
                    await writer.drain()
                except (ConnectionResetError, BrokenPipeError, OSError):
                    return True
            return should_close_after

        try:
            while True:
                try:
                    data = await asyncio.wait_for(
                        reader.read(MAX_READ_BYTES),
                        timeout=READ_TIMEOUT_SECONDS,
                    )
                except (asyncio.TimeoutError, ConnectionResetError, OSError):
                    if pending:
                        if is_http_request(pending):
                            await _emit_http_probe(len(pending))
                        else:
                            cmds, _ = parse_redis_commands(
                                pending,
                                max_commands=None,
                                flush_trailing=True,
                            )
                            await _dispatch_commands(cmds)
                    elif not received_any:
                        await _emit_connect_only()
                    break

                if not data:
                    if pending:
                        if is_http_request(pending):
                            await _emit_http_probe(len(pending))
                        else:
                            cmds, _ = parse_redis_commands(
                                pending,
                                max_commands=None,
                                flush_trailing=True,
                            )
                            await _dispatch_commands(cmds)
                    elif not received_any:
                        await _emit_connect_only()
                    break

                received_any = True
                if len(pending) + len(data) > MAX_BUFFER_BYTES:
                    logger.warning(
                        "Redis buffer cap exceeded from %s:%s; closing",
                        source_ip,
                        source_port,
                    )
                    break

                pending += data
                if is_http_request(pending):
                    await _emit_http_probe(len(pending))
                    break

                cmds, pending = parse_redis_commands(pending, max_commands=None)
                if cmds and await _dispatch_commands(cmds):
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
