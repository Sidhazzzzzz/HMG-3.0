"""Reproducible benchmark for HMG 3.0 Trigger-to-Enforcement and False Positive Rate.

Usage:
  Dry-run (local / CI, no sudo or namespaces needed):
    HMG_ALLOW_DEV_DEFAULTS=1 venv/bin/python scripts/benchmark.py --dry-run

  Live lab mode (requires setup_lab.sh, running FastAPI backend, and nftables):
    HMG_INGEST_KEY=<your-key> venv/bin/python scripts/benchmark.py --runs 30
"""

from __future__ import annotations

import argparse
import math
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, math.ceil((pct / 100.0) * len(ordered)) - 1)
    return ordered[idx]


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def run_dry_run_benchmark(runs: int, benign_count: int) -> tuple[list[float], int, int]:
    """Measure in-process Time-to-Block and false positives using dry-run nftables."""
    os.environ["HMG_NFT_DRY_RUN"] = "1"
    os.environ.setdefault("HMG_ALLOW_DEV_DEFAULTS", "1")

    from backend.containment import get_active_rules, reset_dry_run_rules
    from backend.db import init_db
    from backend.engine import process_event
    from backend.models import HoneypotEventIn

    timings_ms: list[float] = []
    missed_blocks = 0
    false_positives = 0

    with tempfile.TemporaryDirectory(prefix="hmg_bench_") as tmpdir:
        base_time = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

        # 1. Time-to-Block across N attack sequences (each with an isolated DB)
        for i in range(runs):
            os.environ["HMG_DB_PATH"] = str(Path(tmpdir) / f"ttb_{i}.db")
            reset_dry_run_rules()
            init_db()

            attacker_ip = f"10.10.10.{10 + (i % 100)}"
            if attacker_ip == "10.10.10.20":
                attacker_ip = "10.10.10.21"
            t0_dt = base_time + timedelta(minutes=i * 10)

            # Stage A: SSH login attempt (+35, still below auto-block threshold 70)
            process_event(
                HoneypotEventIn(
                    source_ip=attacker_ip,
                    source_port=52000 + i,
                    target_ip="10.10.10.1",
                    target_port=2222,
                    honeypot_service="ssh_decoy",
                    event_type="ssh_login_attempt",
                    details={"username": "root", "session_id": f"bench-{i}"},
                    timestamp=_iso_utc(t0_dt),
                )
            )

            # Stage B: Final triggering decoy probe (+45 -> 80, triggers auto-block)
            trigger = HoneypotEventIn(
                source_ip=attacker_ip,
                source_port=52000 + i,
                target_ip="10.10.10.1",
                target_port=2222,
                honeypot_service="ssh_decoy",
                event_type="ssh_command",
                details={
                    "username": "root",
                    "command": "cat /etc/passwd",
                    "session_id": f"bench-{i}",
                },
                timestamp=_iso_utc(t0_dt + timedelta(seconds=5)),
            )

            start = time.perf_counter()
            process_event(trigger)
            active_ips = {entry["ip"] for entry in get_active_rules(dry_run=True)}
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            if attacker_ip in active_ips:
                timings_ms.append(elapsed_ms)
            else:
                missed_blocks += 1

        # 2. False Positive Rate on benign traffic (Front Desk PC 10.10.10.20)
        os.environ["HMG_DB_PATH"] = str(Path(tmpdir) / "fp.db")
        reset_dry_run_rules()
        init_db()

        benign_start = base_time + timedelta(hours=1)
        for j in range(benign_count):
            ev = HoneypotEventIn(
                source_ip="10.10.10.20",
                source_port=40000 + j,
                target_ip="10.10.10.1",
                target_port=8088,
                honeypot_service="http_decoy",
                event_type="http_probe",
                details={"method": "GET", "path": "/", "kind": "portal_heartbeat"},
                timestamp=_iso_utc(benign_start + timedelta(seconds=j * 2)),
            )
            res = process_event(ev)
            if res.get("quarantine") is not None or res.get("risk_tier") != "noise":
                false_positives += 1

        if get_active_rules(dry_run=True):
            false_positives += 1

        reset_dry_run_rules()

    return timings_ms, missed_blocks, false_positives


def run_live_benchmark(
    runs: int,
    benign_count: int,
    backend_url: str,
    ingest_key: str,
) -> tuple[list[float], int, int]:
    """Measure end-to-end Time-to-Block against a live HMG FastAPI + nftables host."""
    from backend.containment import get_active_rules, release_ip

    headers = {"X-HMG-Ingest-Key": ingest_key}
    timings_ms: list[float] = []
    missed_blocks = 0
    false_positives = 0
    base = backend_url.rstrip("/")

    with httpx.Client(timeout=5.0) as client:
        for i in range(runs):
            attacker_ip = "10.10.10.10"
            try:
                release_ip(attacker_ip, dry_run=False)
            except Exception:
                pass

            now = datetime.now(timezone.utc)
            client.post(
                f"{base}/api/events",
                headers=headers,
                json={
                    "source_ip": attacker_ip,
                    "source_port": 53000 + i,
                    "target_ip": "10.10.10.1",
                    "target_port": 2222,
                    "honeypot_service": "ssh_decoy",
                    "event_type": "ssh_login_attempt",
                    "details": {"username": "root", "session_id": f"live-{i}"},
                    "timestamp": _iso_utc(now),
                },
            ).raise_for_status()

            start = time.perf_counter()
            client.post(
                f"{base}/api/events",
                headers=headers,
                json={
                    "source_ip": attacker_ip,
                    "source_port": 53000 + i,
                    "target_ip": "10.10.10.1",
                    "target_port": 2222,
                    "honeypot_service": "ssh_decoy",
                    "event_type": "ssh_command",
                    "details": {
                        "username": "root",
                        "command": "cat /etc/passwd",
                        "session_id": f"live-{i}",
                    },
                    "timestamp": _iso_utc(now + timedelta(seconds=1)),
                },
            ).raise_for_status()

            enforced = False
            deadline = start + 5.0
            while time.perf_counter() < deadline:
                if any(r["ip"] == attacker_ip for r in get_active_rules(dry_run=False)):
                    enforced = True
                    break
                time.sleep(0.01)

            if enforced:
                timings_ms.append((time.perf_counter() - start) * 1000.0)
            else:
                missed_blocks += 1

            try:
                release_ip(attacker_ip, dry_run=False)
            except Exception:
                pass

        for j in range(benign_count):
            resp = client.post(
                f"{base}/api/events",
                headers=headers,
                json={
                    "source_ip": "10.10.10.20",
                    "source_port": 41000 + j,
                    "target_ip": "10.10.10.1",
                    "target_port": 8088,
                    "honeypot_service": "http_decoy",
                    "event_type": "http_probe",
                    "details": {"method": "GET", "path": "/", "kind": "portal_heartbeat"},
                },
            )
            resp.raise_for_status()
            body = resp.json()
            if body.get("quarantine") is not None or body.get("risk_tier") != "noise":
                false_positives += 1

    return timings_ms, missed_blocks, false_positives


def print_tool_compatibility(gateway_ip: str) -> None:
    print("\nTool Compatibility Verification Commands (run inside attacker netns):")
    print(
        f"  nmap:      sudo ip netns exec attacker nmap -sT -Pn "
        f"-p 8088,2222,4450,6379 {gateway_ip}"
    )
    print(
        f"  hydra:     sudo ip netns exec attacker hydra -l root -p test123 "
        f"-s 2222 ssh://{gateway_ip}"
    )
    print(
        f"  smbclient: sudo ip netns exec attacker smbclient "
        f"//{gateway_ip}/Billing -p 4450 -N"
    )
    print(
        f"  redis-cli: sudo ip netns exec attacker redis-cli "
        f"-h {gateway_ip} -p 6379 INFO"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HMG 3.0 benchmark runner")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run in-process benchmark with HMG_NFT_DRY_RUN=1 and temp SQLite DB",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=30,
        help="Number of Trigger-to-Enforcement attack sequences (default: 30)",
    )
    parser.add_argument(
        "--benign-count",
        type=int,
        default=20,
        help="Number of benign traffic events for false-positive check (default: 20)",
    )
    parser.add_argument(
        "--backend-url",
        default=os.environ.get("HMG_BACKEND_URL", "http://127.0.0.1:8000"),
        help="Backend URL for live mode (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--gateway",
        default=os.environ.get("HMG_GATEWAY_IP", "10.10.10.1"),
        help="Gateway IP printed in tool compatibility commands (default: 10.10.10.1)",
    )
    args = parser.parse_args(argv)

    if args.runs < 1:
        parser.error("--runs must be >= 1")

    mode = "dry-run" if args.dry_run else "live"
    print(f"HMG 3.0 Benchmark (mode={mode}, runs={args.runs}, benign={args.benign_count})")

    if args.dry_run:
        timings_ms, missed_blocks, false_positives = run_dry_run_benchmark(
            runs=args.runs,
            benign_count=args.benign_count,
        )
    else:
        ingest_key = os.environ.get("HMG_INGEST_KEY", "")
        if not ingest_key:
            print("ERROR: HMG_INGEST_KEY is required in live mode.", file=sys.stderr)
            return 2
        timings_ms, missed_blocks, false_positives = run_live_benchmark(
            runs=args.runs,
            benign_count=args.benign_count,
            backend_url=args.backend_url,
            ingest_key=ingest_key,
        )

    p50 = _percentile(timings_ms, 50)
    p95 = _percentile(timings_ms, 95)
    t_min = min(timings_ms) if timings_ms else 0.0
    t_max = max(timings_ms) if timings_ms else 0.0
    fp_rate = (false_positives / args.benign_count * 100.0) if args.benign_count else 0.0

    print(
        f"  Trigger-to-Enforcement (ms): min={t_min:.2f}  p50={p50:.2f}  "
        f"p95={p95:.2f}  max={t_max:.2f}"
    )
    print(f"  Blocks Enforced:    {len(timings_ms)}/{args.runs} (missed={missed_blocks})")
    print(f"  False Positives:    {false_positives}/{args.benign_count} ({fp_rate:.2f}%)")
    print_tool_compatibility(args.gateway)

    return 0 if (missed_blocks == 0 and false_positives == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
