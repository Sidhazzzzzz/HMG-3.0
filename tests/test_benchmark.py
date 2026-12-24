"""Unit tests for scripts/benchmark.py validity guards and CSV output."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.containment import quarantine_ip, reset_dry_run_rules
from scripts import benchmark


def test_benchmark_fails_if_ip_preblocked_before_timer(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Benchmark must abort if the target IP is already enforced before timing."""
    monkeypatch.setenv("HMG_NFT_DRY_RUN", "1")
    monkeypatch.setenv("HMG_ALLOW_DEV_DEFAULTS", "1")
    reset_dry_run_rules()
    quarantine_ip("10.10.10.100", reason="pre-blocked test", dry_run=True)

    # Simulate stale enforcement surviving across runs so the pre-check triggers.
    monkeypatch.setattr(
        "backend.containment.reset_dry_run_rules",
        lambda: None,
    )

    csv_path = tmp_path / "bench.csv"
    try:
        with pytest.raises(RuntimeError, match="already blocked"):
            benchmark.run_dry_run_benchmark(
                runs=1,
                benign_count=0,
                csv_path=csv_path,
            )
    finally:
        monkeypatch.undo()
        reset_dry_run_rules()


def test_benchmark_rotates_ips_and_writes_csv_metadata(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Dry-run rotates IPs in 10.10.10.100-220, expands benign set, and writes CSV."""
    monkeypatch.setenv("HMG_NFT_DRY_RUN", "1")
    monkeypatch.setenv("HMG_ALLOW_DEV_DEFAULTS", "1")
    reset_dry_run_rules()

    csv_path = tmp_path / "results.csv"
    result = benchmark.run_dry_run_benchmark(
        runs=5,
        benign_count=12,
        csv_path=csv_path,
    )
    assert len(result["timings_ms"]) == 5
    assert result["missed_blocks"] == 0
    assert result["false_positives"] == 0
    assert csv_path.is_file()

    with csv_path.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 5
    seen_ips = {row["source_ip"] for row in rows}
    assert len(seen_ips) == 5
    for row in rows:
        octet = int(row["source_ip"].rsplit(".", 1)[1])
        assert 100 <= octet <= 220
        assert float(row["trigger_to_block_ms"]) >= 0.0
        assert row["mode"] == "dry-run"
        assert row["kernel"]
        assert row["nft_version"]
