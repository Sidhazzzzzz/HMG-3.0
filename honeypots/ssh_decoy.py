"""Async SSH deception service with ephemeral Ed25519 key and fake shell."""

from __future__ import annotations

import asyncio
import logging
import re
import shlex
import uuid
from typing import Any
from weakref import WeakKeyDictionary

import asyncssh

from backend.models import HoneypotEventIn, utc_now_iso
from honeypots import common

logger = logging.getLogger("hmg.honeypots.ssh")

DEFAULT_SSH_PORT = 2222
SHELL_PROMPT = "root@clinic-nas:~# "
MAX_COMMAND_LEN = 256

_INLINE_CRED_PATTERNS = (
    # chpasswd input: echo/printf user:secret | [sudo] chpasswd
    re.compile(
        r"(?i)(\b(?:echo|printf)\s+(?:-[ne]+\s+)?(['\"])[^:\s'\"]+:)"
        r"(?:[^'\"\\]|\\(?!n))+"
        r"((?:\\n)?\2\s*\|\s*(?:sudo\s+)?chpasswd\b)"
    ),
    re.compile(
        r"(?i)(\b(?:echo|printf)\s+(?:-[ne]+\s+)?[^:\s'\"]+:)"
        r"([^\s|]+)"
        r"(\s*\|\s*(?:sudo\s+)?chpasswd\b)"
    ),
    # echo/printf password | sudo -S
    re.compile(
        r"(?i)(\b(?:echo|printf)\s+(?:-[ne]+\s+)?(['\"]))"
        r"(?:[^'\"\\]|\\(?!n))+"
        r"((?:\\n)?\2\s*\|\s*sudo\s+(?:-[A-Za-z]*S[A-Za-z]*\b))"
    ),
    re.compile(
        r"(?i)(\b(?:echo|printf)\s+(?:-[ne]+\s+)?)"
        r"([^\s|]+)"
        r"(\s*\|\s*sudo\s+(?:-[A-Za-z]*S[A-Za-z]*\b))"
    ),
    # --password=val / --password val / --user user:pw
    re.compile(r"(?i)(--(?:password|passwd|pwd|pass|pin|pw|token|secret|api[-_]?key)=)(?:'[^']*'|\"[^\"]*\"|\S+)"),
    re.compile(r"(?i)(--(?:password|passwd|pwd|pass|pin|pw|token|secret|api[-_]?key)\s+)(?:'[^']*'|\"[^\"]*\"|\S+)"),
    re.compile(r"(?i)(--user(?:=|\s+)(['\"]?)[^:\s'\"]+:)([^'\"\s]+)(\2)"),
    # curl -u user:pw (with or without space)
    re.compile(r"(?i)(\bcurl\b[^\n]*?\s-u\s*(['\"]?)[^:\s'\"]+:)([^'\"\s]+)(\2)"),
    # sshpass / mysql / mariadb / redis-cli -p<pw> or -p <pw>, redis-cli -a <pw>
    re.compile(r"(?i)(\b(?:mysql|mariadb|sshpass|redis-cli)\b[^\n]*?\s-p\s*)(?:'[^']*'|\"[^\"]*\"|\S+)"),
    re.compile(r"(?i)(\bredis-cli\b[^\n]*?\s-a\s*)(?:'[^']*'|\"[^\"]*\"|\S+)"),
    # htpasswd -b <file> <user> <pw> (including combined flags like -cb / -nb)
    re.compile(r"(?i)(\bhtpasswd\b[^\n]*?\s-[A-Za-z]*b[A-Za-z]*\s+\S+\s+\S+\s+)(?:'[^']*'|\"[^\"]*\"|\S+)"),
    # user:pw@host — preserve @host
    re.compile(r"([A-Za-z0-9._-]+:)([^\s/@'\"]+)(@)"),
    # HTTP API-Key / Authorization header values (e.g., -H "X-API-Key: ..." / Authorization: ...)
    re.compile(r"(?i)((?:x-api-key|authorization)\s*:\s*(?:bearer\s+|basic\s+|token\s+)?)([^'\"\n\r]+)"),
    # Bearer / Basic auth headers
    re.compile(r"(?i)(\b(?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]+)"),
    # ENV / KEY=val secret assignments (e.g. export AWS_SECRET_ACCESS_KEY=..., DB_PASS=..., APP_PIN=...)
    re.compile(
        r"(?i)(\b[A-Za-z0-9_]*(?:password|passwd|pwd|pass|pin|pw|apikey|api[-_]?key|secret|token|auth|credential)[A-Za-z0-9_]*=)"
        r"(?:'[^']*'|\"[^\"]*\"|\S+)"
    ),
)


def redact_ssh_command(command: str) -> str:
    """Redact inline credentials and cap command length before telemetry emission."""
    cleaned = command[:MAX_COMMAND_LEN]
    for pattern in _INLINE_CRED_PATTERNS:
        if pattern.groups == 4:
            cleaned = pattern.sub(r"\1[REDACTED]\4", cleaned)
        elif pattern.groups == 3:
            cleaned = pattern.sub(r"\1[REDACTED]\3", cleaned)
        else:
            cleaned = pattern.sub(r"\1[REDACTED]", cleaned)
    return cleaned

FAKE_ETC_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
    "postgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash\n"
    "billing:x:1001:1001:Clinic Billing Service:/home/billing:/bin/bash\n"
)

FAKE_IFCONFIG = (
    "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
    "        inet 10.10.10.1  netmask 255.255.255.0  broadcast 10.10.10.255\n"
    "        ether 02:42:0a:0a:0a:01  txqueuelen 1000  (Ethernet)\n"
    "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
    "        inet 127.0.0.1  netmask 255.0.0.0\n"
)

FAKE_IP_A = (
    "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
    "    inet 127.0.0.1/8 scope host lo\n"
    "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n"
    "    inet 10.10.10.1/24 brd 10.10.10.255 scope global eth0\n"
)

FAKE_PS_AUX = (
    "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
    "root           1  0.0  0.2 167920 11240 ?        Ss   08:00   0:02 /sbin/init\n"
    "root         412  0.0  0.1  15420  6120 ?        Ss   08:00   0:00 sshd: /usr/sbin/sshd -D\n"
    "postgres     580  0.1  1.4 214520 58400 ?        Ss   08:01   0:05 /usr/lib/postgresql/15/bin/postgres\n"
    "billing      712  0.2  0.9 102480 38120 ?        Sl   08:01   0:11 python3 /opt/billing/server.py\n"
    "root         904  0.0  0.1   8512  4120 pts/0    Ss   11:20   0:00 -bash\n"
)

FAKE_ROOT_LS = "backup.sh  billing_notes.txt  clinic_keys.bak\n"
FAKE_ROOT_LS_LA = (
    "total 24\n"
    "drwx------ 3 root root 4096 Dec 18 08:00 .\n"
    "drwxr-xr-x 1 root root 4096 Dec 18 08:00 ..\n"
    "-rw------- 1 root root  412 Dec 17 19:12 .bash_history\n"
    "drwx------ 2 root root 4096 Dec 15 10:00 .ssh\n"
    "-rwx------ 1 root root  540 Dec 16 14:22 backup.sh\n"
    "-rw-r--r-- 1 root root  318 Dec 17 09:40 billing_notes.txt\n"
    "-rw------- 1 root root 1024 Dec 17 11:05 clinic_keys.bak\n"
)


def simulate_shell_command(
    command_line: str,
    cwd: str = "/root",
) -> tuple[str, str, bool]:
    """Simulate a shell command purely in Python without ever executing on the host.

    Returns ``(output, new_cwd, should_exit)``.
    """
    stripped = command_line.strip()
    if not stripped:
        return "", cwd, False

    try:
        tokens = shlex.split(stripped)
    except ValueError:
        tokens = stripped.split()

    cmd = tokens[0]
    args = tokens[1:]

    if cmd in {"exit", "logout", "quit"}:
        return "logout\n", cwd, True
    if cmd == "whoami":
        return "root\n", cwd, False
    if cmd == "id":
        return "uid=0(root) gid=0(root) groups=0(root)\n", cwd, False
    if cmd == "pwd":
        return f"{cwd}\n", cwd, False
    if cmd == "uname":
        if "-a" in args:
            return (
                "Linux clinic-nas 5.15.0-107-generic #117-Ubuntu SMP "
                "x86_64 GNU/Linux\n",
                cwd,
                False,
            )
        return "Linux\n", cwd, False
    if cmd == "ls":
        if any(flag in args for flag in ("-la", "-al", "-l", "-a")):
            return FAKE_ROOT_LS_LA, cwd, False
        return FAKE_ROOT_LS, cwd, False
    if cmd == "cd":
        target = args[0] if args else "/root"
        new_cwd = target if target.startswith("/") else f"{cwd.rstrip('/')}/{target}"
        return "", new_cwd, False
    if cmd == "cat":
        target = args[0] if args else ""
        if target == "/etc/passwd":
            return FAKE_ETC_PASSWD, cwd, False
        if target in {"billing_notes.txt", "/root/billing_notes.txt"}:
            return (
                "Protected billing DB host: 10.10.20.50\n"
                "Nightly export runs at 02:00 UTC via backup.sh\n",
                cwd,
                False,
            )
        if not target:
            return "cat: missing file operand\n", cwd, False
        return f"cat: {target}: No such file or directory\n", cwd, False
    if cmd == "ifconfig":
        return FAKE_IFCONFIG, cwd, False
    if cmd == "ip":
        if args and args[0].startswith("a"):
            return FAKE_IP_A, cwd, False
        return FAKE_IP_A, cwd, False
    if cmd == "ps":
        return FAKE_PS_AUX, cwd, False
    if cmd == "wget":
        url = next((a for a in args if not a.startswith("-")), "http://localhost/")
        filename = url.rstrip("/").rsplit("/", 1)[-1] or "index.html"
        return (
            f"--2026-12-18 11:26:00--  {url}\n"
            f"Connecting to {url}... connected.\n"
            "HTTP request sent, awaiting response... 200 OK\n"
            f"Length: 4096 (4.0K) [application/x-sh]\n"
            f"Saving to: '{filename}'\n\n"
            f"'{filename}' saved [4096/4096]\n",
            cwd,
            False,
        )
    if cmd == "curl":
        url = next((a for a in args if not a.startswith("-")), "http://localhost/")
        return f"#!/bin/sh\n# simulated response for {url}\necho ok\n", cwd, False

    return f"bash: {cmd}: command not found\n", cwd, False


class DecoySSHServer(asyncssh.SSHServer):
    """AsyncSSH server accepting any password and tracking connection metadata."""

    def __init__(
        self,
        target_ip: str,
        target_port: int,
        sessions: WeakKeyDictionary[asyncssh.SSHServerConnection, dict[str, Any]],
    ) -> None:
        self.target_ip = target_ip
        self.target_port = target_port
        self.sessions = sessions
        self._conn: asyncssh.SSHServerConnection | None = None
        self._source_ip = "unknown"
        self._source_port: int | None = None
        self._session_id = uuid.uuid4().hex[:12]

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        peer = conn.get_extra_info("peername")
        if peer:
            self._source_ip = str(peer[0])
            self._source_port = int(peer[1])
        sock = conn.get_extra_info("sockname")
        if sock and int(sock[1]) > 0:
            self.target_port = int(sock[1])
        self.sessions[conn] = {
            "session_id": self._session_id,
            "source_ip": self._source_ip,
            "source_port": self._source_port,
            "target_port": self.target_port,
            "username": "root",
        }

    def begin_auth(self, username: str) -> bool:
        if self._conn is not None and self._conn in self.sessions:
            self.sessions[self._conn]["username"] = username
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        if self._conn is not None and self._conn in self.sessions:
            self.sessions[self._conn]["username"] = username

        logger.info(
            "SSH login accepted (decoy) session=%s from %s:%s user=%s",
            self._session_id,
            self._source_ip,
            self._source_port,
            username,
        )
        event = HoneypotEventIn(
            source_ip=self._source_ip,
            source_port=self._source_port,
            target_ip=self.target_ip,
            target_port=self.target_port,
            protocol="tcp",
            honeypot_service="ssh_decoy",
            event_type="ssh_login_attempt",
            severity="critical",
            details={
                "session_id": self._session_id,
                "username": username,
                "password_redacted": True,
                "password_length": len(password),
            },
        )
        asyncio.create_task(common.emit_event(event))
        return True


def _prompt_for_cwd(cwd: str) -> str:
    if cwd == "/root":
        return SHELL_PROMPT
    return f"root@clinic-nas:{cwd}# "


async def _emit_ssh_command(
    *,
    source_ip: str,
    source_port: int | None,
    target_ip: str,
    target_port: int,
    session_id: str,
    username: str,
    command: str,
) -> None:
    ts = utc_now_iso()
    event = HoneypotEventIn(
        source_ip=source_ip,
        source_port=source_port,
        target_ip=target_ip,
        target_port=target_port,
        protocol="tcp",
        honeypot_service="ssh_decoy",
        event_type="ssh_command",
        severity="critical",
        timestamp=ts,
        details={
            "session_id": session_id,
            "username": username[:64],
            "command": redact_ssh_command(command),
            "timestamp": ts,
        },
    )
    await common.emit_event(event)


async def start_ssh_decoy(
    host: str | None = None,
    port: int | None = None,
) -> asyncssh.SSHAcceptor:
    """Create and bind the SSH decoy server with an in-memory Ed25519 host key."""
    bind_host = host or common.get_bind_host("HMG_SSH_HOST")
    bind_port = (
        port
        if port is not None
        else common.get_bind_port("HMG_SSH_PORT", DEFAULT_SSH_PORT)
    )
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    sessions: WeakKeyDictionary[asyncssh.SSHServerConnection, dict[str, Any]] = (
        WeakKeyDictionary()
    )

    async def handle_client(process: asyncssh.SSHServerProcess[str]) -> None:
        conn = process.channel.get_connection()
        meta = sessions.get(conn) or {
            "session_id": uuid.uuid4().hex[:12],
            "source_ip": "unknown",
            "source_port": None,
            "target_port": bind_port,
            "username": process.get_extra_info("username") or "root",
        }
        session_id = meta["session_id"]
        source_ip = meta["source_ip"]
        source_port = meta["source_port"]
        actual_target_port = meta.get("target_port") or bind_port
        username = meta["username"]
        cwd = "/root"

        if process.command:
            output, cwd, _ = simulate_shell_command(process.command, cwd=cwd)
            await _emit_ssh_command(
                source_ip=source_ip,
                source_port=source_port,
                target_ip=bind_host,
                target_port=actual_target_port,
                session_id=session_id,
                username=username,
                command=process.command,
            )
            if output:
                process.stdout.write(output)
            process.exit(0)
            return

        process.stdout.write(
            "Welcome to clinic-nas (Ubuntu 22.04.4 LTS x86_64)\n"
            f"{_prompt_for_cwd(cwd)}"
        )

        try:
            async for raw_line in process.stdin:
                cmd_line = raw_line.strip()
                if cmd_line:
                    output, cwd, should_exit = simulate_shell_command(
                        cmd_line, cwd=cwd
                    )
                    await _emit_ssh_command(
                        source_ip=source_ip,
                        source_port=source_port,
                        target_ip=bind_host,
                        target_port=actual_target_port,
                        session_id=session_id,
                        username=username,
                        command=cmd_line,
                    )
                    if output:
                        process.stdout.write(output)
                    if should_exit:
                        break
                process.stdout.write(_prompt_for_cwd(cwd))
        except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
            pass
        finally:
            process.exit(0)

    server = await asyncssh.create_server(
        lambda: DecoySSHServer(bind_host, bind_port, sessions),
        bind_host,
        bind_port,
        server_host_keys=[host_key],
        process_factory=handle_client,
    )
    logger.info("Starting SSH decoy on %s:%s", bind_host, bind_port)
    return server


async def run_ssh_decoy(
    host: str | None = None,
    port: int | None = None,
) -> None:
    """Run the SSH decoy until cancelled."""
    server = await start_ssh_decoy(host=host, port=port)
    try:
        await server.wait_closed()
    except asyncio.CancelledError:
        server.close()
        await server.wait_closed()
        raise


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        asyncio.run(run_ssh_decoy())
    except KeyboardInterrupt:
        pass
