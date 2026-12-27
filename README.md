# HMG 3.0

**Honeypot gateway that detects lateral movement on a LAN and drops attackers in the Linux kernel via `nftables`.**

[![CI](https://github.com/Sidhazzzzzz/HMG-3.0/actions/workflows/ci.yml/badge.svg)](https://github.com/Sidhazzzzzz/HMG-3.0/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python_3-0f172a?style=flat&logo=python&logoColor=38bdf8)
![FastAPI](https://img.shields.io/badge/FastAPI-0f172a?style=flat&logo=fastapi&logoColor=10b981)
![nftables](https://img.shields.io/badge/Linux_nftables-0f172a?style=flat&logo=linux&logoColor=ef4444)
![SQLite](https://img.shields.io/badge/SQLite-0f172a?style=flat&logo=sqlite&logoColor=60a5fa)
![React](https://img.shields.io/badge/React_19-0f172a?style=flat&logo=react&logoColor=38bdf8)
![Three.js](https://img.shields.io/badge/Three.js-0f172a?style=flat&logo=threedotjs&logoColor=f8fafc)

[Architecture](#architecture) · [Live Console](#live-console) · [Benchmarks](#benchmarks) · [Threat Model](#threat-model--honest-limitations) · [Quickstart](#quickstart)

![SOC Analyst 3D Topology](docs/images/analyst-3d.png)

## Live Console

| Clinic Owner View (Light Mode 3D Shield) | MedCare Clinic Portal (Post-Quarantine Block) |
| --- | --- |
| ![Clinic Owner View Light Mode](docs/images/owner-light.png) | ![MedCare Clinic Portal Blocked](docs/images/clinic-blocked.png) |

## Architecture

```mermaid
flowchart TB
    subgraph LAN["LAN Zone · 10.10.10.0/24"]
        direction LR
        FD["Front Desk PC<br/>10.10.10.20"]:::safe
        ATK["Suspicious Host<br/>10.10.10.10"]:::danger
    end

    subgraph GW["HMG Gateway · 10.10.10.1"]
        direction TB
        DECOYS["4 Async Decoys<br/>HTTP :8088 · SSH :2222 · SMB :4450 · Redis :6379"]:::decoy
        API["FastAPI Engine (:8000)<br/>5-Min Correlation & MITRE Scoring"]:::core
        subgraph ENF[" "]
            direction LR
            DB["SQLite SHA-256<br/>Append-Only Audit Chain"]:::core
            NFT["Linux nftables<br/>inet hmg_guard @quarantined_ips (1h TTL)"]:::danger
        end
        DECOYS -->|"Loopback POST /api/events"| API
        API --> DB
        API -->|"Score >= 70"| NFT
    end

    subgraph PROT["Protected Zone · 10.10.20.0/24"]
        SRV["MedCare Clinic Billing Server<br/>10.10.20.50:8080"]:::safe
    end

    FD -->|"Allowed Bypass Lane"| SRV
    ATK -->|"Probes / Lateral Movement"| DECOYS
    NFT -.->|"DROP Forward + Console"| SRV

    classDef safe fill:#0d3b2e,stroke:#22c55e,color:#ecfdf5,stroke-width:1.5px
    classDef danger fill:#450a0a,stroke:#ef4444,color:#fef2f2,stroke-width:1.5px
    classDef decoy fill:#422006,stroke:#f59e0b,color:#fffbeb,stroke-width:1.5px
    classDef core fill:#0f172a,stroke:#38bdf8,color:#f0f9ff,stroke-width:1.5px
```

- **`noise` (`0–39`):** Logged in SQLite and Analyst View; filtered out of Owner View.
- **`medium` (`40–69`):** Marked `pending_approval` with a plain-English summary (`Block` / `Dismiss`).
- **`high` (`70–100`):** Auto-quarantined in `inet hmg_guard @quarantined_ips` when Automatic Blocking is enabled; decoys remain reachable to keep capturing attacker behavior.

<details>
<summary><strong>Security &amp; Hardening Controls (click to expand)</strong></summary>

- **Fail-closed startup:** Outside `HMG_ALLOW_DEV_DEFAULTS=1`, startup refuses `HMG_AUTH_DISABLED=1`, default values, or short secrets (`HMG_OWNER_PIN >= 6`, `HMG_ANALYST_PASSWORD >= 12`, `HMG_INGEST_KEY >= 12`, `HMG_AUTH_SECRET >= 16`).
- **RBAC policy:** HS256 bearer tokens with `owner` (PIN) and `analyst` (credentials) roles enforced via `require_operator` / `require_analyst`. Turning off auto-blocking via `POST /api/protection` requires the Owner PIN for `owner`; analysts toggle directly with `actor=analyst:...`.
- **Single-use WebSocket tickets:** `POST /api/ws-ticket` issues 30s single-use tickets for `/ws?ticket=...`. JWTs never appear in WebSocket URLs; missing, legacy `?token=`, expired, or reused tickets close with code `1008`.
- **Recursive telemetry sanitization:** `sanitize_details()` in `honeypots/common.py` redacts nested credential/token keys and caps depth (`4`), collection items (`50`), and string length (`256`). HTTP skips raw `text/plain`/malformed JSON bodies and query values; Redis logs command name and `arg_count` only; SSH has common credential forms redacted (`-p`, `-a`, `--password`, `sudo -S`, `htpasswd -b`, `X-API-Key`, `Authorization`, `user:pw@host`, `chpasswd`); SMB records protocol, byte count, and known share names only.
- **Loopback ingestion & flood caps:** `POST /api/events` requires both `X-HMG-Ingest-Key` and a loopback peer (`127.0.0.1` / `::1`), with per-source rate limiting (`60/60s`, tracked via `dropped_events`), a 100-event correlation window cap, and `asyncio.to_thread` offloading for blocking `nft` and SQLite work. `GET /api/incidents` omits `replay_steps` (returned only on `GET /api/incidents/{id}`).
- **Cached health & active-block guards:** `/api/health` caches `verify_audit_chain()` status (60s TTL, warmed at startup, refreshed on `GET /api/audit/verify`). Dismissing an actively enforced incident returns `409 Conflict`, and firewall failures return explicit `pending_approval` (`blocking_failed: true`), `enforced: null`, or `503` without `500` crashes.
- **No-spoof login rate limit:** `POST /api/auth/login` and owner auto-block disable confirmation cap failures at `5/60s` strictly per `request.client.host` (run Uvicorn with `--no-proxy-headers`).

</details>

## Benchmarks

Results from a **100-run sequential Linux namespace lab benchmark** (`Linux 7.0.0-48-generic`, `nftables v1.1.6`) with rotated source IPs (`10.10.10.100–10.10.10.199`), pre-block assertions before each timer start, and expanded benign decoy traffic. Raw per-run rows are in [benchmark_results.csv](benchmark_results.csv).

**Measurement boundary:** `scripts/benchmark.py` posts directly to `/api/events` and measures `trigger_to_block_ms` from event POST to the IP appearing in the `inet hmg_guard @quarantined_ips` `nftables` set (not end-to-end decoy-to-packet-drop latency).

| Mode | Runs / Benign | Min (ms) | p50 (ms) | p95 (ms) | Max (ms) | Enforced | False Positives |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Live Kernel** (`nftables` netns) | 100 / 20 | 256.98 | **335.19** | **437.41** | 503.47 | 100/100 (missed=0) | 0/20 listed benign scenarios (0.00%) |
| **Dry-Run** (in-memory set) | 30 / 20 | 7.33 | 12.90 | 14.37 | 16.37 | 30/30 | 0/20 listed benign scenarios (0.00%) |

<details>
<summary><strong>Tool Compatibility Verification Commands (click to expand)</strong></summary>

```bash
# Run from the attacker namespace against the 4 decoys on 10.10.10.1
sudo ip netns exec attacker nmap -sT -Pn -p 8088,2222,4450,6379 10.10.10.1
sudo ip netns exec attacker hydra -l root -p test123 -s 2222 ssh://10.10.10.1
sudo ip netns exec attacker redis-cli -h 10.10.10.1 -p 6379 INFO
# Note: The SMB decoy (:4450) reads once without completing SMB2 negotiation,
# so real smbclient/Windows clients do not reach share-name scoring (use raw TCP/UNC probes in lab tests).
```

</details>

## Threat Model & Honest Limitations

- **Server quarantine, not full L2 isolation:** `inet hmg_guard` drops forwarded traffic to `10.10.20.50` and console ports `{8000, 5173}` from quarantined IPs. Direct Layer-2 peer-to-peer traffic between hosts on `10.10.10.0/24` is not blocked without switch-level 802.1X/PVLAN support.
- **IP-based blocking limitations:** A device that changes its IP address escapes an IP-based block; a LAN host spoofing another IP could trigger a block against a legitimate PC.
- **Decoy-dependent detection:** Detection requires touching a decoy; direct attacks against `10.10.20.50` bypass decoys.
- **SMB decoy negotiation scope:** The SMB decoy (`:4450`) reads a single packet without completing SMB2 negotiation, so real `smbclient`/Windows clients do not reach share-name scoring (only raw share-name probes trigger `smb_share_probe`).
- **Non-standard decoy ports:** Decoys listen on `8088`, `2222`, `4450`, and `6379`, so scans limited to `80/22/445` miss them.
- **1-hour default TTL:** Rules expire automatically via `flags timeout; timeout 1h`. Expired blocks surface as `Block ended` / `ENDED` and re-block only on a new high-risk event while auto-blocking is enabled.
- **Single-node in-memory state:** Login rate limits, WebSocket tickets, ingestion buckets, and active WebSocket clients live in memory inside a single FastAPI worker.
- **Demo clinic portal scope:** The MedCare billing portal has no login and uses synthetic data.
- **Tamper-evident, not tamper-proof audit log:** The SQLite SHA-256 hash chain detects accidental or naive edits via triggers and `verify_audit_chain()`, but a privileged local attacker with DB write access can rewrite it.

## Quickstart

### 1. Clean Install

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
(cd frontend && npm ci)
```

### 2. Local Dev (Vite Proxy + Dry-Run)

```bash
# Terminal 1: Backend (dev defaults + in-memory nftables simulation)
HMG_ALLOW_DEV_DEFAULTS=1 HMG_NFT_DRY_RUN=1 \
  venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers

# Terminal 2: Frontend dev server (proxies /api and /ws to 127.0.0.1:8000)
cd frontend && npm run dev
```

### 3. Production LAN (Console Bound to `127.0.0.1` + `setup_lab.sh`)

FastAPI serves `frontend/dist` directly on non-`/api`, non-`/ws` routes. Bind Uvicorn to `127.0.0.1` by default so the console and loopback-only `/api/events` stay local to the gateway.

```bash
(cd frontend && npm run build)
sudo bash setup_lab.sh

export HMG_OWNER_PIN="<6+-char-pin>"
export HMG_ANALYST_PASSWORD="<12+-char-password>"
export HMG_INGEST_KEY="<12+-char-random-key>"
export HMG_AUTH_SECRET="<16+-char-hmac-secret>"

# Start services in separate terminals
venv/bin/uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
sudo ip netns exec protected venv/bin/python3 protected_portal/server.py
HMG_INGEST_KEY="$HMG_INGEST_KEY" venv/bin/python3 honeypots/run_all.py

# Run autonomous 5-stage attack demo
sudo ip netns exec attacker venv/bin/python3 scripts/worm_attack.py
```

**LAN TLS via reverse proxy:** When exposing the console on a LAN behind a local TLS reverse proxy, (1) deny `/api/events` at the proxy, (2) block the proxy port in `nftables` for `@quarantined_ips`, and (3) keep Uvicorn running with `--no-proxy-headers` — note that behind a local reverse proxy, all clients share the `127.0.0.1` login rate-limit bucket.

### 4. Tests & Benchmarks

```bash
HMG_ALLOW_DEV_DEFAULTS=1 venv/bin/pytest -v
(cd frontend && npm run lint && npm test && npm run build)
HMG_ALLOW_DEV_DEFAULTS=1 venv/bin/python scripts/benchmark.py --dry-run
HMG_INGEST_KEY="$HMG_INGEST_KEY" venv/bin/python scripts/benchmark.py --runs 100
```

<details>
<summary><strong>Environment Variables Reference</strong></summary>

| Variable | Requirement / Default | Purpose |
| --- | --- | --- |
| `HMG_OWNER_PIN` | Required in prod (`>= 6` chars) | Clinic Owner PIN login & disable-protection check. |
| `HMG_ANALYST_USER` | Default: `analyst` | SOC Analyst username. |
| `HMG_ANALYST_PASSWORD` | Required in prod (`>= 12` chars) | SOC Analyst password. |
| `HMG_INGEST_KEY` | Required in prod (`>= 12` chars) | Shared secret for `X-HMG-Ingest-Key` on loopback `/api/events`. |
| `HMG_AUTH_SECRET` | Required in prod (`>= 16` chars) | HMAC-SHA256 token signing secret. |
| `HMG_AUTH_DISABLED` | Must be unset/`false` in prod | Bypass auth (dev/tests only). |
| `HMG_ALLOW_DEV_DEFAULTS` | Unset (`1` for dev/CI only) | Permit dev defaults and synthetic testclient loopback. |
| `HMG_NFT_DRY_RUN` | Unset (`1` simulates in memory) | Disable live `sudo -n nft` calls. |
| `HMG_DB_PATH` | Default: `hmg.db` | SQLite database file path. |
| `HMG_WEBHOOK_URL` | Optional | Outbound JSON webhook for `medium`/`high` alerts. |
| `HMG_TELEGRAM_BOT_TOKEN` / `HMG_TELEGRAM_CHAT_ID` | Optional | Outbound Telegram alert config for `medium`/`high` alerts. |

</details>
