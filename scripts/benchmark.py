"""Reproducible benchmark for HMG 3.0 trigger_to_block_ms and False Positive Rate.

Usage:
  Dry-run (local / CI, default 30 runs):
    HMG_ALLOW_DEV_DEFAULTS=1 venv/bin/python scripts/benchmark.py --dry-run

  Live lab mode (requires setup_lab.sh, running FastAPI backend, default 100 runs):
    HMG_INGEST_KEY=<your-key> venv/bin/python scripts/benchmark.py --runs 100
"""

from __future__ import annotations

import argparse
import csv
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

IP_POOL_START = 100
IP_POOL_END = 220
DEFAULT_CSV_PATH = PROJECT_ROOT / "benchmark_results.csv"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, math.ceil((pct / 100.0) * len(ordered)) - 1)
    return ordered[idx]


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _rotated_attacker_ip(run_index: int) -> str:
    pool_size = IP_POOL_END - IP_POOL_START + 1
    octet = IP_POOL_START + (run_index % pool_size)
    return f"10.10.10.{octet}"


def _collect_env_metadata() -> tuple[str, str]:
    kernel = f"{platform.system()} {platform.release()}"
    try:
        proc = subprocess.run(
            ["nft", "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2.0,
        )
        nft_version = (proc.stdout or proc.stderr or "").strip() or "unavailable"
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired):
        nft_version = "unavailable"
    return kernel, nft_version


def _assert_not_preblocked(ip: str, active_ips: set[str], run_index: int) -> None:
    if ip in active_ips:
        raise RuntimeError(
            f"Invalid benchmark state: target IP {ip} is already blocked before run {run_index}"
        )


def _build_benign_event(
    idx: int,
    source_ip: str,
    timestamp: str,
) -> dict[str, Any]:
    """Generate realistic non-malicious events touching decoys below risk thresholds."""
    kind = idx % 4
    if kind == 0:
        return {
            "source_ip": source_ip,
            "source_port": 40000 + idx,
            "target_ip": "10.10.10.1",
            "target_port": 8088,
            "protocol": "tcp",
            "honeypot_service": "http_decoy",
            "event_type": "http_probe",
            "details": {"method": "GET", "path": "/hom", "note": "mistyped URL"},
            "timestamp": timestamp,
        }
    if kind == 1:
        return {
            "source_ip": source_ip,
            "source_port": 40000 + idx,
            "target_ip": "10.10.10.1",
            "target_port": 8088,
            "protocol": "tcp",
            "honeypot_service": "http_decoy",
            "event_type": "http_sensitive_probe",
            "details": {"method": "GET", "path": "/login", "note": "single login view"},
            "timestamp": timestamp,
        }
    if kind == 2:
        return {
            "source_ip": source_ip,
            "source_port": 40000 + idx,
            "target_ip": "10.10.10.1",
            "target_port": 6379,
            "protocol": "tcp",
            "honeypot_service": "redis_decoy",
            "event_type": "redis_probe",
            "details": {"command": "PING", "note": "health check"},
            "timestamp": timestamp,
        }
    return {
        "source_ip": source_ip,
        "source_port": 40000 + idx,
        "target_ip": "10.10.10.1",
        "target_port": 8088,
        "protocol": "tcp",
        "honeypot_service": "http_decoy",
        "event_type": "http_probe",
        "details": {"method": "GET", "path": "/favicon.ico", "note": "benign port probe"},
        "timestamp": timestamp,
    }


def _write_csv(csv_path: Path, rows: list[dict[str, Any]]) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "run",
        "source_ip",
        "trigger_to_block_ms",
        "enforced",
        "mode",
        "kernel",
        "nft_version",
        "timestamp_utc",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def run_dry_run_benchmark(
    runs: int,
    benign_count: int,
    csv_path: str | Path | None = DEFAULT_CSV_PATH,
) -> dict[str, Any]:
    """Measure in-process trigger_to_block_ms and false positives in dry-run mode."""
    os.environ["HMG_NFT_DRY_RUN"] = "1"
    os.environ.setdefault("HMG_ALLOW_DEV_DEFAULTS", "1")

    from backend import containment
    from backend.db import init_db
    from backend.engine import process_event
    from backend.models import HoneypotEventIn

    kernel, nft_version = _collect_env_metadata()
    timings_ms: list[float] = []
    csv_rows: list[dict[str, Any]] = []
    missed_blocks = 0
    false_positives = 0

    with tempfile.TemporaryDirectory(prefix="hmg_bench_") as tmpdir:
        base_time = datetime(2026, 12, 24, 9, 0, 0, tzinfo=timezone.utc)

        for i in range(runs):
            os.environ["HMG_DB_PATH"] = str(Path(tmpdir) / f"ttb_{i}.db")
            containment.reset_dry_run_rules()
            init_db()

            attacker_ip = _rotated_attacker_ip(i)
            t0_dt = base_time + timedelta(minutes=i * 10)

            pre_active = {entry["ip"] for entry in containment.get_active_rules(dry_run=True)}
            _assert_not_preblocked(attacker_ip, pre_active, i)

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

            pre_trigger_active = {
                entry["ip"] for entry in containment.get_active_rules(dry_run=True)
            }
            _assert_not_preblocked(attacker_ip, pre_trigger_active, i)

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
            active_ips = {entry["ip"] for entry in containment.get_active_rules(dry_run=True)}
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            enforced = attacker_ip in active_ips
            if enforced:
                timings_ms.append(elapsed_ms)
            else:
                missed_blocks += 1

            csv_rows.append(
                {
                    "run": i + 1,
                    "source_ip": attacker_ip,
                    "trigger_to_block_ms": f"{elapsed_ms:.3f}",
                    "enforced": str(enforced).lower(),
                    "mode": "dry-run",
                    "kernel": kernel,
                    "nft_version": nft_version,
                    "timestamp_utc": _iso_utc(datetime.now(timezone.utc)),
                }
            )

        # False Positive Rate across realistic non-malicious decoy traffic
        os.environ["HMG_DB_PATH"] = str(Path(tmpdir) / "fp.db")
        containment.reset_dry_run_rules()
        init_db()

        benign_start = base_time + timedelta(hours=12)
        for j in range(benign_count):
            # Space benign checks across >5m windows so normal single touches stay noise.
            ev_dict = _build_benign_event(
                idx=j,
                source_ip="10.10.10.20",
                timestamp=_iso_utc(benign_start + timedelta(minutes=j * 6)),
            )
            res = process_event(HoneypotEventIn(**ev_dict))
            if res.get("quarantine") is not None or res.get("risk_tier") != "noise":
                false_positives += 1

        if containment.get_active_rules(dry_run=True):
            false_positives += 1

        containment.reset_dry_run_rules()

    if csv_path is not None:
        _write_csv(Path(csv_path), csv_rows)

    return {
        "timings_ms": timings_ms,
        "missed_blocks": missed_blocks,
        "false_positives": false_positives,
        "csv_path": str(csv_path) if csv_path is not None else None,
        "kernel": kernel,
        "nft_version": nft_version,
    }


def run_live_benchmark(
    runs: int,
    benign_count: int,
    backend_url: str,
    ingest_key: str,
    csv_path: str | Path | None = DEFAULT_CSV_PATH,
) -> dict[str, Any]:
    """Measure end-to-end trigger_to_block_ms against a live HMG FastAPI + nftables host."""
    from backend import containment

    kernel, nft_version = _collect_env_metadata()
    headers = {"X-HMG-Ingest-Key": ingest_key}
    timings_ms: list[float] = []
    csv_rows: list[dict[str, Any]] = []
    missed_blocks = 0
    false_positives = 0
    base = backend_url.rstrip("/")

    with httpx.Client(timeout=5.0) as client:
        for i in range(runs):
            attacker_ip = _rotated_attacker_ip(i)
            try:
                containment.release_ip(attacker_ip, dry_run=False)
            except Exception:
                pass

            pre_active = {r["ip"] for r in containment.get_active_rules(dry_run=False)}
            _assert_not_preblocked(attacker_ip, pre_active, i)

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

            pre_trigger_active = {
                r["ip"] for r in containment.get_active_rules(dry_run=False)
            }
            _assert_not_preblocked(attacker_ip, pre_trigger_active, i)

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
                if any(
                    r["ip"] == attacker_ip
                    for r in containment.get_active_rules(dry_run=False)
                ):
                    enforced = True
                    break
                time.sleep(0.01)

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            if enforced:
                timings_ms.append(elapsed_ms)
            else:
                missed_blocks += 1

            csv_rows.append(
                {
                    "run": i + 1,
                    "source_ip": attacker_ip,
                    "trigger_to_block_ms": f"{elapsed_ms:.3f}",
                    "enforced": str(enforced).lower(),
                    "mode": "live",
                    "kernel": kernel,
                    "nft_version": nft_version,
                    "timestamp_utc": _iso_utc(datetime.now(timezone.utc)),
                }
            )

            try:
                containment.release_ip(attacker_ip, dry_run=False)
            except Exception:
                pass

        for j in range(benign_count):
            # Rotate benign source IPs (10.10.10.20..49) so each single benign touch is independent.
            benign_ip = f"10.10.10.{20 + (j % 30)}"
            ev_dict = _build_benign_event(
                idx=j,
                source_ip=benign_ip,
                timestamp=_iso_utc(datetime.now(timezone.utc)),
            )
            resp = client.post(
                f"{base}/api/events",
                headers=headers,
                json=ev_dict,
            )
            resp.raise_for_status()
            body = resp.json()
            if body.get("quarantine") is not None or body.get("risk_tier") != "noise":
                false_positives += 1

    if csv_path is not None:
        _write_csv(Path(csv_path), csv_rows)

    return {
        "timings_ms": timings_ms,
        "missed_blocks": missed_blocks,
        "false_positives": false_positives,
        "csv_path": str(csv_path) if csv_path is not None else None,
        "kernel": kernel,
        "nft_version": nft_version,
    }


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
        default=None,
        help="Number of attack runs (default: 30 for --dry-run, 100 for live)",
    )
    parser.add_argument(
        "--benign-count",
        type=int,
        default=20,
        help="Number of benign traffic events for false-positive check (default: 20)",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_CSV_PATH),
        help=f"Output CSV path for per-run results (default: {DEFAULT_CSV_PATH.name})",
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

    runs = args.runs if args.runs is not None else (30 if args.dry_run else 100)
    if runs < 1:
        parser.error("--runs must be >= 1")

    mode = "dry-run" if args.dry_run else "live"
    print(f"HMG 3.0 Benchmark (mode={mode}, runs={runs}, benign={args.benign_count})")

    if args.dry_run:
        result = run_dry_run_benchmark(
            runs=runs,
            benign_count=args.benign_count,
            csv_path=args.output,
        )
    else:
        ingest_key = os.environ.get("HMG_INGEST_KEY", "")
        if not ingest_key:
            print("ERROR: HMG_INGEST_KEY is required in live mode.", file=sys.stderr)
            return 2
        result = run_live_benchmark(
            runs=runs,
            benign_count=args.benign_count,
            backend_url=args.backend_url,
            ingest_key=ingest_key,
            csv_path=args.output,
        )

    timings_ms = result["timings_ms"]
    missed_blocks = result["missed_blocks"]
    false_positives = result["false_positives"]
    p50 = _percentile(timings_ms, 50)
    p95 = _percentile(timings_ms, 95)
    t_min = min(timings_ms) if timings_ms else 0.0
    t_max = max(timings_ms) if timings_ms else 0.0
    fp_rate = (false_positives / args.benign_count * 100.0) if args.benign_count else 0.0

    print(
        f"  trigger_to_block_ms: min={t_min:.2f}  p50={p50:.2f}  "
        f"p95={p95:.2f}  max={t_max:.2f}"
    )
    print(f"  Blocks Enforced:     {len(timings_ms)}/{runs} (missed={missed_blocks})")
    print(f"  False Positives:     {false_positives}/{args.benign_count} ({fp_rate:.2f}%)")
    print(f"  Environment:         kernel={result['kernel']}  nft={result['nft_version']}")
    print(f"  CSV Output:          {result['csv_path']}")
    print_tool_compatibility(args.gateway)

    return 0 if (missed_blocks == 0 and false_positives == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
