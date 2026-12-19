"""Zero-dependency Community Clinic Patient & Billing Portal for HMG 3.0 live demos."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8080

PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Community Clinic — Patient &amp; Billing Portal</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090a0d;
      --surface: #101217;
      --border: #222631;
      --text: #edf0f5;
      --muted: #8b93a7;
      --green: #22c55e;
      --red: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 24px;
    }
    .container {
      max-width: 820px;
      margin: 0 auto;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 16px 20px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      margin-bottom: 20px;
    }
    h1 {
      margin: 0;
      font-size: 18px;
      font-weight: 600;
    }
    .subtitle {
      font-size: 12px;
      color: var(--muted);
      margin-top: 2px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    .heartbeat {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      border: 1px solid rgba(34,197,94,0.35);
      background: rgba(34,197,94,0.10);
      color: var(--green);
    }
    .heartbeat.offline {
      border-color: rgba(239,68,68,0.40);
      background: rgba(239,68,68,0.12);
      color: var(--red);
    }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: currentColor;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }
    .card-header {
      padding: 12px 20px;
      border-bottom: 1px solid var(--border);
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
    }
    th, td {
      text-align: left;
      padding: 12px 20px;
      border-bottom: 1px solid var(--border);
    }
    tr:last-child td { border-bottom: none; }
    th {
      font-size: 12px;
      font-weight: 500;
      color: var(--muted);
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-variant-numeric: tabular-nums;
      font-size: 13px;
    }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 12px;
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .badge.ok {
      color: var(--green);
      border-color: rgba(34,197,94,0.3);
      background: rgba(34,197,94,0.08);
    }
    footer {
      margin-top: 14px;
      font-size: 12px;
      color: var(--muted);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      display: flex;
      justify-content: space-between;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Community Clinic Patient &amp; Billing Portal</h1>
        <div class="subtitle">Protected Zone · Clinic Billing Server (10.10.20.50:8080)</div>
      </div>
      <div id="heartbeat" class="heartbeat">
        <span class="dot"></span>
        <span id="heartbeat-text">ONLINE</span>
      </div>
    </header>

    <section class="card">
      <div class="card-header">
        <span>Today's Patient Queue &amp; Billing Status (Synthetic Demo Data)</span>
        <span class="mono">4 records</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>Ref</th>
            <th>Department</th>
            <th>Visit</th>
            <th>Balance</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td class="mono">PAT-1041</td>
            <td>Family Medicine</td>
            <td>Checkup</td>
            <td class="mono">$120.00</td>
            <td><span class="badge ok">Paid</span></td>
          </tr>
          <tr>
            <td class="mono">PAT-1042</td>
            <td>Pediatrics</td>
            <td>Immunization</td>
            <td class="mono">$45.00</td>
            <td><span class="badge">Pending Insurance</span></td>
          </tr>
          <tr>
            <td class="mono">PAT-1043</td>
            <td>Lab Services</td>
            <td>Blood Panel</td>
            <td class="mono">$85.00</td>
            <td><span class="badge ok">Cleared</span></td>
          </tr>
          <tr>
            <td class="mono">PAT-1044</td>
            <td>Billing Desk</td>
            <td>Follow-up</td>
            <td class="mono">$60.00</td>
            <td><span class="badge">In Queue</span></td>
          </tr>
        </tbody>
      </table>
    </section>

    <footer>
      <span>Heartbeat poll: 1.5s interval</span>
      <span id="last-check">Last check: pending...</span>
    </footer>
  </div>

  <script>
    const badge = document.getElementById('heartbeat');
    const label = document.getElementById('heartbeat-text');
    const lastCheck = document.getElementById('last-check');

    async function pollHeartbeat() {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2200);
      try {
        const res = await fetch('/api/heartbeat', {
          cache: 'no-store',
          signal: controller.signal,
        });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = await res.json();
        badge.classList.remove('offline');
        label.textContent = 'ONLINE';
        lastCheck.textContent = 'Last check: ' + (data.timestamp || new Date().toISOString());
      } catch (err) {
        badge.classList.add('offline');
        label.textContent = 'CONNECTION LOST / BLOCKED';
        lastCheck.textContent = 'Last check: FAILED (' + new Date().toISOString() + ')';
      } finally {
        clearTimeout(timer);
      }
    }

    pollHeartbeat();
    setInterval(pollHeartbeat, 1500);
  </script>
</body>
</html>
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ClinicPortalHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the synthetic clinic portal and heartbeat JSON API."""

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/api/heartbeat":
            body = json.dumps(
                {
                    "status": "online",
                    "server": "Clinic Billing Server",
                    "timestamp": _utc_now_iso(),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/":
            body = PORTAL_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = json.dumps({"detail": "Not found"}).encode("utf-8")
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        # Keep stdout clean during live namespace demos.
        return


def create_portal_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> ThreadingHTTPServer:
    """Create a threaded stdlib HTTP server for the protected clinic portal."""
    return ThreadingHTTPServer((host, port), ClinicPortalHandler)


def main() -> None:
    host = os.environ.get("HMG_PORTAL_HOST", DEFAULT_HOST)
    port = int(os.environ.get("HMG_PORTAL_PORT", str(DEFAULT_PORT)))
    server = create_portal_server(host=host, port=port)
    print(f"Community Clinic Portal listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
