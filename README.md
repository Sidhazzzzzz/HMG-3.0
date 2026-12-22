# HMG 3.0 — Automated Honeypot Microsegmentation Gateway

![CI](https://github.com/Sidhazzzzzz/HMG-3.0/actions/workflows/ci.yml/badge.svg)

HMG 3.0 is a deception-driven threat detection and `nftables` server-quarantine gateway for small offices and clinics. It pairs four async decoy services with a 3-tier risk engine, atomic kernel quarantine sets, a tamper-evident SHA-256 audit log, and a dual-role React console (Clinic Owner View + SOC Analyst View with interactive 2D and procedural 3D topologies).

`Python 3 · FastAPI · AsyncIO · Linux nftables · SQLite · React 19 · Tailwind v4 · Three.js`

![HMG 3.0 SOC Analyst 3D Topology](docs/images/analyst-3d.png)

## Interface & Live Containment Showcase

| Clinic Owner View (Light Mode 3D Shield & Bypass Lane) | Protected MedCare Clinic Portal (Post-Quarantine Block) |
| --- | --- |
| ![Clinic Owner View Light Mode 3D Shield](docs/images/owner-light.png) | ![MedCare Clinic Portal Disconnected and Blocked](docs/images/clinic-blocked.png) |

## Architecture

```mermaid
flowchart LR
  subgraph LAN["LAN Zone (10.10.10.0/24)"]
    FD["Front Desk PC (10.10.10.20)"]
    AT["Suspicious Host (10.10.10.10)"]
  end

  subgraph GW["HMG Gateway (10.10.10.1)"]
    DECOYS["4 Async Decoys (HTTP :8088, SSH :2222, SMB :4450, Redis :6379)"]
    API["FastAPI (:8000) + Risk Engine + React Console"]
    DB["SQLite SHA-256 Audit Chain"]
    NFT["inet hmg_guard @quarantined_ips (1h TTL)"]
  end

  subgraph PROT["Protected Zone (10.10.20.0/24)"]
    BILL["MedCare Clinic Billing Server (10.10.20.50:8080)"]
  end

  FD -->|"Allowed bypass"| BILL
  AT -->|"Probe / lateral movement"| DECOYS
  DECOYS -->|"Loopback POST /api/events"| API
  API --> DB
  API -->|"Score >= 70"| NFT
  NFT -.->|"Hard DROP (quarantined IPs)"| BILL
```

- **Decoys remain reachable after quarantine** by design so HMG keeps capturing attacker activity while dropping access to `10.10.20.50` and management console ports `{8000, 5173}`.
- **3-tier risk engine** (5-minute correlation window, multi-protocol lateral-movement bonus, MITRE ATT&CK v20.1 tags):
  - `noise` (`0–39`): recorded in SQLite and Analyst View; hidden from Owner View.
  - `medium` (`40–69`): `pending_approval` with plain-English owner summary (`Block` / `Dismiss`).
  - `high` (`70–100`): `auto_quarantined` when Automatic Blocking is enabled.

## Security & Hardening

- **Fail-closed startup:** When `HMG_ALLOW_DEV_DEFAULTS=1` is not set, startup refuses missing or public default values for `HMG_OWNER_PIN`, `HMG_ANALYST_PASSWORD`, and `HMG_INGEST_KEY`, missing or short `HMG_AUTH_SECRET` (`< 16` chars), and `HMG_AUTH_DISABLED=1`.
- **RBAC & single-use WebSocket tickets:** HS256 bearer auth with `owner` (PIN) and `analyst` (credentials) roles enforced via `require_operator` / `require_analyst` (`POST /api/protection` requires Owner PIN to disable; analysts toggle directly with `actor=analyst:...`). Clients request a 30-second single-use ticket from `POST /api/ws-ticket` and connect to `/ws?ticket=...`—JWTs are never placed in WebSocket URLs, and missing, legacy `?token=`, expired, or reused tickets are closed with code `1008`.
- **Recursive telemetry sanitization:** Shared `sanitize_details()` in `honeypots/common.py` recursively redacts sensitive keys (`password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `authorization`, `access_token`, `client_secret`, `credential`) across nested dicts/lists and truncates oversized strings for all four decoys; `http_decoy.py` also sanitizes query params and replaces raw unparsed bodies with redacted byte counts.
- **Loopback ingestion & rate limiting:** `POST /api/events` requires both `X-HMG-Ingest-Key` and a loopback peer (`127.0.0.1` / `::1`). Login and owner auto-block disable confirmation enforce 5 failures / 60s strictly per `request.client.host` (run Uvicorn with `--no-proxy-headers`).
- **Tamper-evident audit & DPDP 2023 posture:** Append-only SQLite `audit_log` protected by `BEFORE UPDATE` / `BEFORE DELETE` triggers and SHA-256 hash chaining (`GET /api/audit/verify`). All storage stays local with zero third-party trackers, CDNs, or cookies (`sessionStorage` JWT only).

## Threat Model & Honest Limitations

- **Targeted server quarantine, not full L2 isolation:** HMG adds offending `10.10.10.0/24` hosts (excluding `10.10.10.1`, `10.10.20.1`, `10.10.20.50`) to `inet hmg_guard` `@quarantined_ips`, dropping forwarded traffic to `10.10.20.50` and management console ports `{8000, 5173}`. It does not block Layer-2 peer-to-peer traffic between two hosts on the same LAN subnet without switch-level 802.1X/PVLAN enforcement.
- **1-hour default TTL:** Rules expire automatically via `flags timeout; timeout 1h`. The console queries live kernel state (`enforced: true/false`) and marks expired blocks as `Block ended` / `ENDED`.
- **Single-node in-memory state:** Login rate limits, WebSocket tickets, and active WebSocket connections live in memory inside a single FastAPI worker.
- **Local tamper-evident chain vs. external KMS:** SQLite triggers and SHA-256 chaining detect local tampering via `verify_audit_chain()`, but do not replace an off-box WORM sink or external KMS-signed ledger against a host root compromise.

## Benchmarks

| Mode | Runs + Benign | Trigger-to-Enforcement (ms) — min | p50 | p95 | max | Blocks Enforced | False Positives |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| **Live Kernel (`nftables` Linux netns)** | `runs=30, benign=20` | `201.40 ms` | `270.50 ms` | `344.09 ms` | `631.89 ms` | `30/30` (`missed=0`) | `0/20` (`0.00%`) |
| **Dry-Run (`--dry-run`, in-memory set)** | `runs=10, benign=20` | `10.43 ms` | `14.28 ms` | `17.25 ms` | `17.25 ms` | `10/10` (`missed=0`) | `0/20` (`0.00%`) |

The ~220 ms gap between dry-run and live enforcement comes from spawning `sudo -n nft add element` as a subprocess plus the SQLite `BEGIN IMMEDIATE` SHA-256 audit-chain commit inside a VirtualBox VM; switching to `libnftables` bindings is a future sub-50 ms optimization.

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

When `frontend/dist` exists, FastAPI serves `/assets` and the SPA fallback for non-`/api`, non-`/ws` routes:

```bash
cd frontend && npm ci && npm run build && cd ..

export HMG_OWNER_PIN="<strong-pin>"
export HMG_ANALYST_PASSWORD="<strong-password>"
export HMG_INGEST_KEY="<strong-random-key>"
export HMG_AUTH_SECRET="<strong-hmac-secret-at-least-16-chars>"

venv/bin/uvicorn backend.main:app --host 10.10.10.1 --port 8000 --no-proxy-headers
```

### 3. Live Linux Namespace Lab Demo

```bash
# Create LAN / Protected namespaces and inet hmg_guard table (idempotent)
sudo bash setup_lab.sh

# Start MedCare Clinic Billing Server on 10.10.20.50:8080
sudo ip netns exec protected venv/bin/python3 protected_portal/server.py

# Start all 4 decoys bound to 10.10.10.1
HMG_INGEST_KEY="<strong-random-key>" venv/bin/python3 honeypots/run_all.py

# Run autonomous 5-stage worm simulation (use --fast for 0.2s delays)
sudo ip netns exec attacker venv/bin/python3 scripts/worm_attack.py
```

### Environment Variables

| Variable | Purpose |
| --- | --- |
| `HMG_OWNER_PIN` | Required Clinic Owner PIN in production (non-default). |
| `HMG_ANALYST_USER` | Analyst username (default: `analyst`). |
| `HMG_ANALYST_PASSWORD` | Required SOC Analyst password in production (non-default). |
| `HMG_INGEST_KEY` | Required shared secret for `X-HMG-Ingest-Key` on loopback `/api/events`. |
| `HMG_AUTH_SECRET` | Required HMAC-SHA256 signing secret in production (at least 16 characters; ephemeral fallback only when `HMG_ALLOW_DEV_DEFAULTS=1`). |
| `HMG_AUTH_DISABLED` | Must remain unset/`false` in production (refused without `HMG_ALLOW_DEV_DEFAULTS=1`). |
| `HMG_ALLOW_DEV_DEFAULTS` | Set `1` **only** for local dev, testing, and CI. |
| `HMG_NFT_DRY_RUN` | Set `1` to simulate `nftables` set operations in memory. |
| `HMG_DB_PATH` | SQLite database path (default: `hmg.db`). |
| `HMG_WEBHOOK_URL` | Optional outbound webhook URL (`medium`/`high` alerts only). |
| `HMG_TELEGRAM_BOT_TOKEN` / `HMG_TELEGRAM_CHAT_ID` | Optional outbound Telegram alert config (`medium`/`high` alerts only). |

## Verification & Benchmark Commands

```bash
# Backend unit & API tests
HMG_ALLOW_DEV_DEFAULTS=1 venv/bin/pytest -v

# Frontend lint, tests & production build
cd frontend && npm run lint && npm test && npm run build

# Reproducible Trigger-to-Enforcement benchmark (dry-run / CI, default 30 runs)
HMG_ALLOW_DEV_DEFAULTS=1 venv/bin/python scripts/benchmark.py --dry-run

# Live namespace benchmark (requires setup_lab.sh, running backend, and matching HMG_INGEST_KEY)
HMG_INGEST_KEY="<your-key>" venv/bin/python scripts/benchmark.py --runs 30
```
