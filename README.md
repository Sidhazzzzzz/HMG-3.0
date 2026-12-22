# HMG 3.0 — Automated Honeypot Microsegmentation Gateway

HMG 3.0 is a local-first deception and server-quarantine gateway designed for small offices and clinics. It pairs four lightweight decoy services with explainable risk scoring, atomic kernel `nftables` quarantine sets, a tamper-evident SHA-256 audit log, and a dual-role web console (plain-English **Clinic Owner View** + **SOC Analyst View** with interactive 2D and procedural 3D topologies).

## Architecture

```text
+---------------------------+        +-----------------------------------+        +----------------------------+
|  LAN Zone (10.10.10.0/24) |        |     HMG Gateway (10.10.10.1)      |        | Protected Zone (10.10.20/24)|
|                           |        |                                   |        |                            |
|  Front Desk PC            |------->|  Allowed Bypass Lane              |------->|  Clinic Billing Server     |
|  10.10.10.20              |        |                                   |        |  10.10.20.50:8080          |
|                           |        |  4 Decoy Sensors (local ingest):  |        |  (/api/heartbeat)          |
|  Suspicious / Unknown     |------->|    HTTP  :8088 (billing portal)   |        |                            |
|  10.10.10.10              |        |    SSH   :2222 (simulated shell)  |   X    |                            |
|                           |        |    SMB   :4450 (share probe)      |--[DROP]   inet hmg_guard            |
|                           |        |    Redis :6379 (RESP probe)       |   X    |  @quarantined_ips (1h TTL) |
+---------------------------+        |                                   |        +----------------------------+
                                     |  FastAPI (:8000) + SQLite Audit   |
                                     |  React Console (2D / 3D + Replay) |
                                     +-----------------------------------+
```

- **Decoys remain reachable after quarantine** by design so HMG continues capturing attacker behavior while blocking access to the protected server and management console.
- **3-tier risk engine** (5-minute correlation window, multi-protocol lateral-movement bonus, MITRE ATT&CK v20.1 tags):
  - `noise` (`0–39`): logged in SQLite, hidden from Owner View.
  - `medium` (`40–69`): `pending_approval` with plain-English owner summary (Block / Dismiss).
  - `high` (`70–100`): `auto_quarantined` when Automatic Blocking is enabled.

## Threat Model & Honest Limitations

- **Enforcement scope is *server quarantine*, not full LAN isolation.** HMG adds offending LAN IPv4 addresses (`10.10.10.0/24`, excluding `10.10.10.1`, `10.10.20.1`, `10.10.20.50`) to `inet hmg_guard` `@quarantined_ips`, dropping:
  - Forwarded traffic to `10.10.20.50` (`forward` chain).
  - Management console access on `tcp dport { 8000, 5173 }` (`input` chain).
- **Layer-2 peer-to-peer traffic is not blocked.** Because hosts on `10.10.10.0/24` share a bridge/subnet, HMG cannot stop direct L2 frames between two LAN peers without switch-level 802.1X/PVLAN support.
- **Default quarantine TTL is 1 hour** (`flags timeout; timeout 1h`). The UI tracks live kernel enforcement (`enforced: true/false`) and displays expired blocks as `Block ended` / `ENDED`.
- **Single-node state.** Rate-limit timestamps and WebSocket connections live in memory inside a single FastAPI worker.

## Security & Compliance

- **Fail-closed secrets:** Startup refuses missing or public default values for `HMG_OWNER_PIN`, `HMG_ANALYST_PASSWORD`, and `HMG_INGEST_KEY` unless `HMG_ALLOW_DEV_DEFAULTS=1` is explicitly set (development/CI only).
- **RBAC & authentication:** Signed bearer tokens (stdlib HS256) with `owner` (PIN) and `analyst` (username/password) roles; `/ws` requires `?token=<jwt>` and rejects unauthorized clients with code `1008`.
- **Loopback-only ingestion:** `POST /api/events` requires both `X-HMG-Ingest-Key` and a loopback client address (`127.0.0.1` / `::1`).
- **Rate limiting without header spoofing:** `POST /api/auth/login` and owner auto-block disable confirmation enforce 5 failures / 60s strictly per `request.client.host`. Always start Uvicorn with `--no-proxy-headers`.
- **Password redaction:** HTTP and SSH/Redis decoys never persist raw passwords—only `password_redacted: true` and `password_length`.
- **Tamper-evident audit ledger:** Append-only SQLite `audit_log` protected by `BEFORE UPDATE`/`BEFORE DELETE` triggers and verified via SHA-256 hash chaining (`GET /api/audit/verify`).
- **India DPDP Act 2023 posture:** Local-only SQLite storage, zero third-party trackers/CDNs/cookies (`sessionStorage` JWT only), and minimal decoy telemetry.

### Key Environment Variables

| Variable | Purpose |
| --- | --- |
| `HMG_OWNER_PIN` | Required Clinic Owner PIN (non-default in production). |
| `HMG_ANALYST_USER` | Analyst username (default: `analyst`). |
| `HMG_ANALYST_PASSWORD` | Required SOC Analyst password (non-default in production). |
| `HMG_INGEST_KEY` | Required shared secret for `X-HMG-Ingest-Key` on loopback `/api/events`. |
| `HMG_AUTH_SECRET` | Optional HMAC signing secret (ephemeral per-process if unset). |
| `HMG_ALLOW_DEV_DEFAULTS` | Set `1` **only** for local dev/testing/CI. |
| `HMG_NFT_DRY_RUN` | Set `1` to simulate `nftables` set operations in memory. |
| `HMG_DB_PATH` | SQLite database path (default: `hmg.db`). |
| `HMG_WEBHOOK_URL` | Optional outbound webhook URL (medium/high alerts only). |
| `HMG_TELEGRAM_BOT_TOKEN` / `HMG_TELEGRAM_CHAT_ID` | Optional outbound Telegram alert config (medium/high only). |

## Quickstart

### 1. Local Development (Vite Proxy + FastAPI)

```bash
# Terminal 1: Backend (dev defaults + dry-run nftables)
HMG_ALLOW_DEV_DEFAULTS=1 HMG_NFT_DRY_RUN=1 \
  venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers

# Terminal 2: Frontend dev server (proxies /api and /ws to 127.0.0.1:8000)
cd frontend && npm ci && npm run dev
```

### 2. Single-Process Production / LAN Serving

When `frontend/dist` exists, FastAPI automatically serves `/assets` and the SPA fallback for non-`/api`, non-`/ws` routes:

```bash
cd frontend && npm ci && npm run build && cd ..

export HMG_OWNER_PIN="<strong-pin>"
export HMG_ANALYST_PASSWORD="<strong-password>"
export HMG_INGEST_KEY="<strong-random-key>"
export HMG_AUTH_SECRET="<strong-hmac-secret>"

venv/bin/uvicorn backend.main:app --host 10.10.10.1 --port 8000 --no-proxy-headers
```

### 3. Live Linux Namespace Lab Demo

```bash
# Create LAN / Protected namespaces and inet hmg_guard table (idempotent)
sudo bash setup_lab.sh

# Start victim portal on 10.10.20.50:8080
sudo ip netns exec protected venv/bin/python3 protected_portal/server.py

# Start all 4 decoys bound to 10.10.10.1
HMG_INGEST_KEY="<strong-random-key>" venv/bin/python3 honeypots/run_all.py

# Run autonomous 5-stage worm simulation (use --fast for 0.2s delays)
sudo ip netns exec attacker venv/bin/python3 scripts/worm_attack.py
```

## Benchmarks

| Mode | Runs + Benign | Min | p50 | p95 | Max | Blocks Enforced | False Positives |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| **Live Kernel (`nftables` Linux netns)** | 10 + 20 | `216.37 ms` | `237.64 ms` | `277.80 ms` | `277.80 ms` | `10/10` (`missed=0`) | `0/20` (`0.00%`) |
| **Dry-Run (`--dry-run`, in-memory set)** | 10 + 20 | `10.43 ms` | `14.28 ms` | `17.25 ms` | `17.25 ms` | `10/10` (`missed=0`) | `0/20` (`0.00%`) |

The ~220 ms gap between dry-run and live enforcement comes from spawning `sudo -n nft add element` as a subprocess plus the SQLite `BEGIN IMMEDIATE` SHA-256 audit-chain commit inside a VirtualBox VM; switching to `libnftables` bindings is a future sub-50 ms optimization.

## Verification & Benchmark Commands

```bash
# Backend unit & API tests
HMG_ALLOW_DEV_DEFAULTS=1 venv/bin/pytest -v

# Frontend lint, tests & production build
cd frontend && npm run lint && npm test && npm run build

# Reproducible Time-to-Block & false-positive benchmark (dry-run / CI)
HMG_ALLOW_DEV_DEFAULTS=1 venv/bin/python scripts/benchmark.py --dry-run

# Live namespace benchmark (requires setup_lab.sh, running backend, and matching HMG_INGEST_KEY)
HMG_INGEST_KEY="<your-key>" venv/bin/python scripts/benchmark.py --runs 10
```

<!-- Screenshots placeholder: add PNGs under docs/ before linking them here. -->
