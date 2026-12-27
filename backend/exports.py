"""Threat intelligence (STIX 2.1, blocklist) and plain-English Owner brief exports."""

from __future__ import annotations

import html
import uuid
from typing import Any
from urllib.parse import urlparse

from backend.containment import FORBIDDEN_IPS
from backend.models import normalize_utc_iso, utc_now_iso


def _escape_stix_value(value: str) -> str:
    """Escape backslashes and single quotes for STIX 2.1 pattern string literals."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _is_forbidden_ip(ip: str) -> bool:
    return ip.strip() in FORBIDDEN_IPS


def _is_forbidden_url(url: str) -> bool:
    try:
        host = urlparse(url).hostname
    except ValueError:
        return False
    return bool(host and host in FORBIDDEN_IPS)


def _unique_non_empty(values: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for val in values:
        if isinstance(val, str):
            cleaned = val.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                result.append(cleaned)
    return result


def build_stix_bundle(incident: dict[str, Any]) -> dict[str, Any]:
    """Build a valid STIX 2.1 bundle for an enriched HMG 3.0 incident."""
    now_iso = utc_now_iso()
    created = normalize_utc_iso(incident.get("first_seen") or now_iso)
    modified = normalize_utc_iso(incident.get("last_seen") or now_iso)

    identity_id = f"identity--{uuid.uuid4()}"
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": created,
            "modified": modified,
            "name": "HMG 3.0 Automated Honeypot Microsegmentation Gateway",
            "identity_class": "system",
        }
    ]

    object_refs: list[str] = []
    iocs = incident.get("iocs") or {}

    raw_ips: list[str] = []
    if incident.get("source_ip"):
        raw_ips.append(str(incident["source_ip"]))
    if isinstance(iocs.get("ips"), list):
        raw_ips.extend(str(ip) for ip in iocs["ips"])

    for ip in _unique_non_empty(raw_ips):
        if _is_forbidden_ip(ip):
            continue
        ind_id = f"indicator--{uuid.uuid4()}"
        object_refs.append(ind_id)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created_by_ref": identity_id,
                "created": created,
                "modified": modified,
                "name": f"Suspicious IPv4 {ip}",
                "indicator_types": ["malicious-activity"],
                "pattern": f"[ipv4-addr:value = '{_escape_stix_value(ip)}']",
                "pattern_type": "stix",
                "valid_from": created,
            }
        )

    raw_urls = iocs.get("urls") if isinstance(iocs.get("urls"), list) else []
    for url in _unique_non_empty([str(u) for u in raw_urls]):
        if _is_forbidden_url(url):
            continue
        ind_id = f"indicator--{uuid.uuid4()}"
        object_refs.append(ind_id)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created_by_ref": identity_id,
                "created": created,
                "modified": modified,
                "name": f"Observed URL {url}",
                "indicator_types": ["malicious-activity"],
                "pattern": f"[url:value = '{_escape_stix_value(url)}']",
                "pattern_type": "stix",
                "valid_from": created,
            }
        )

    mitre_tags = (
        incident.get("mitre_tags")
        if isinstance(incident.get("mitre_tags"), list)
        else []
    )
    for tag in mitre_tags:
        if not isinstance(tag, dict):
            continue
        ext_id = str(tag.get("id", "")).strip()
        if not ext_id:
            continue
        ap_id = f"attack-pattern--{uuid.uuid4()}"
        object_refs.append(ap_id)
        tactic = str(tag.get("tactic", "")).strip()
        name = str(tag.get("name") or ext_id)
        description = f"MITRE ATT&CK v20.1 {ext_id}" + (
            f" ({tactic})" if tactic else ""
        )
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": ap_id,
                "created_by_ref": identity_id,
                "created": created,
                "modified": modified,
                "name": name,
                "description": description,
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": ext_id,
                    }
                ],
            }
        )

    note_refs = object_refs or [identity_id]
    inc_id = incident.get("id", "unknown")
    risk_score = incident.get("risk_score", 0)
    risk_tier = incident.get("risk_tier", "unknown")
    event_count = incident.get("event_count", 0)
    status = incident.get("status", "unknown")

    objects.append(
        {
            "type": "note",
            "spec_version": "2.1",
            "id": f"note--{uuid.uuid4()}",
            "created_by_ref": identity_id,
            "created": created,
            "modified": modified,
            "abstract": f"HMG 3.0 Incident #{inc_id} Summary",
            "content": (
                f"Incident #{inc_id} ({status}): risk_score={risk_score}/100, "
                f"risk_tier={risk_tier}, event_count={event_count}. "
                f"{incident.get('owner_summary') or incident.get('reason') or ''}"
            ).strip(),
            "object_refs": note_refs,
        }
    )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "objects": objects,
    }


def build_blocklist(incident: dict[str, Any]) -> str:
    """Build a plain-text firewall/SIEM blocklist excluding protected/gateway IPs."""
    generated = utc_now_iso()
    inc_id = incident.get("id", "unknown")
    risk_score = incident.get("risk_score", 0)
    risk_tier = incident.get("risk_tier", "unknown")
    iocs = incident.get("iocs") or {}

    raw_ips: list[str] = []
    if incident.get("source_ip"):
        raw_ips.append(str(incident["source_ip"]))
    if isinstance(incident.get("source_ips"), list):
        raw_ips.extend(str(ip) for ip in incident["source_ips"])
    ips = [ip for ip in _unique_non_empty(raw_ips) if not _is_forbidden_ip(ip)]

    raw_urls = iocs.get("urls") if isinstance(iocs.get("urls"), list) else []
    urls = [
        url
        for url in _unique_non_empty([str(u) for u in raw_urls])
        if not _is_forbidden_url(url)
    ]

    lines = [
        "# HMG 3.0 Firewall / SIEM Blocklist Export",
        f"# Incident ID: {inc_id}",
        f"# Risk Score: {risk_score}/100 (tier: {risk_tier})",
        f"# Generated: {generated}",
        f"# Excluded protected/gateway IPs: {', '.join(sorted(FORBIDDEN_IPS))}",
        "",
        "# IPv4 Addresses",
    ]
    if ips:
        lines.extend(ips)
    else:
        lines.append("# (none)")

    lines.extend(["", "# URLs"])
    if urls:
        lines.extend(urls)
    else:
        lines.append("# (none)")

    lines.append("")
    return "\n".join(lines)


def _format_event_plain_text(event: dict[str, Any]) -> str:
    """Plain-English owner-friendly description with zero technical jargon."""
    service = str(event.get("honeypot_service", "decoy"))
    etype = str(event.get("event_type", "event"))

    if etype == "ssh_command":
        return "Attempted to run a discovery or download command inside the decoy trap"
    if etype == "ssh_login_attempt":
        return "Attempted to sign in to remote control access on the decoy trap"
    if service == "http_decoy" or etype.startswith("http_"):
        return "Tried to open a restricted clinic portal page"
    if service == "smb_decoy" or etype == "smb_probe":
        return "Searched for shared billing folders on the office network"
    if service == "redis_decoy" or etype == "redis_probe":
        return "Probed the internal cache service"
    return "Unusual activity observed on a clinic decoy trap"


def _format_event_technical(event: dict[str, Any]) -> str:
    """Raw technical event detail for the IT appendix (caller must html.escape)."""
    service = str(event.get("honeypot_service", "decoy"))
    etype = str(event.get("event_type", "event"))
    details = event.get("details") or {}

    if etype == "ssh_command":
        return f"[{service}/{etype}] command={details.get('command', '')}"
    if etype == "ssh_login_attempt":
        return f"[{service}/{etype}] username={details.get('username', 'unknown')} password_redacted={details.get('password_redacted', True)}"
    if service == "http_decoy" or etype.startswith("http_"):
        return f"[{service}/{etype}] {details.get('method', 'GET')} {details.get('path', '/')}"
    if service == "smb_decoy" or etype == "smb_probe":
        shares = details.get("shares") or []
        return f"[{service}/{etype}] shares={', '.join(str(s) for s in shares) if isinstance(shares, list) else shares}"
    if service == "redis_decoy" or etype == "redis_probe":
        return f"[{service}/{etype}] command={details.get('command', 'unknown')}"
    return f"[{service}/{etype}]"


def _recommended_next_steps(status: str) -> list[str]:
    if status in ("auto_quarantined", "quarantined"):
        return [
            "Keep this device isolated from the Clinic Billing Server until an IT technician inspects it.",
            "Check whether the device was running outdated software or unexpected programs.",
            "If this activity was legitimate maintenance, click Unblock / Undo in the HMG dashboard.",
        ]
    if status == "pending_approval":
        return [
            "Confirm whether staff were intentionally using this device to probe internal tools.",
            "If unrecognized, click Block Device immediately in the HMG dashboard.",
            "If approved maintenance, click Dismiss to clear this notice.",
        ]
    if status == "released":
        return [
            "Monitor this device over the next 24 hours to verify normal behavior.",
            "Share this brief with your IT support contact if unexpected alerts return.",
        ]
    return [
        "No immediate action is required. Keep a copy of this brief for your records.",
        "Contact your IT support provider if you notice recurring alerts from this device.",
    ]


def build_owner_brief_html(incident: dict[str, Any]) -> str:
    """Build a standalone, printable, XSS-safe plain-English HTML incident brief."""
    inc_id = html.escape(str(incident.get("id", "unknown")), quote=True)
    friendly_name = html.escape(
        str(incident.get("friendly_name") or incident.get("source_ip") or "Unknown Device"),
        quote=True,
    )
    source_ip = html.escape(str(incident.get("source_ip", "unknown")), quote=True)
    status_raw = str(incident.get("status", "unknown"))
    status_labels = {
        "auto_quarantined": "Automatically Blocked",
        "quarantined": "Blocked by Staff",
        "pending_approval": "Needs Your Review",
        "released": "Block Removed",
        "dismissed": "Dismissed",
    }
    status_label = html.escape(status_labels.get(status_raw, status_raw), quote=True)
    risk_tier = html.escape(str(incident.get("risk_tier", "unknown")).title(), quote=True)
    risk_score = html.escape(str(incident.get("risk_score", 0)), quote=True)
    summary = html.escape(
        str(incident.get("owner_summary") or incident.get("reason") or ""),
        quote=True,
    )
    generated = html.escape(utc_now_iso(), quote=True)

    timeline = incident.get("timeline") if isinstance(incident.get("timeline"), list) else []
    timeline_rows: list[str] = []
    tech_rows: list[str] = []
    for ev in timeline:
        if not isinstance(ev, dict):
            continue
        ts = html.escape(str(ev.get("timestamp", "")), quote=True)
        desc = html.escape(_format_event_plain_text(ev), quote=True)
        tech_desc = html.escape(_format_event_technical(ev), quote=True)
        timeline_rows.append(
            f"<tr><td class=\"mono\">{ts}</td><td>{desc}</td></tr>"
        )
        tech_rows.append(
            f"<tr><td class=\"mono\">{ts}</td><td class=\"mono\">{tech_desc}</td></tr>"
        )
    timeline_html = (
        "\n".join(timeline_rows)
        if timeline_rows
        else '<tr><td colspan="2">No individual events recorded.</td></tr>'
    )
    tech_html = (
        "\n".join(tech_rows)
        if tech_rows
        else '<tr><td colspan="2">No technical events recorded.</td></tr>'
    )

    steps_html = "\n".join(
        f"<li>{html.escape(step, quote=True)}</li>"
        for step in _recommended_next_steps(status_raw)
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>HMG 3.0 Incident Brief #{inc_id}</title>
  <style>
    body {{
      font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
      color: #111827;
      background: #f9fafb;
      margin: 0;
      padding: 24px;
      line-height: 1.5;
    }}
    .sheet {{
      max-width: 780px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #e5e7eb;
      border-radius: 8px;
      padding: 28px 32px;
    }}
    header {{
      border-bottom: 1px solid #e5e7eb;
      padding-bottom: 14px;
      margin-bottom: 20px;
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 8px;
    }}
    h1 {{ font-size: 20px; margin: 0; }}
    h2 {{ font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; color: #4b5563; margin: 22px 0 8px; }}
    .meta {{ font-size: 12px; color: #6b7280; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .summary-box {{
      background: #f3f4f6;
      border: 1px solid #e5e7eb;
      border-radius: 6px;
      padding: 14px 16px;
      font-size: 15px;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }}
    th {{ color: #4b5563; font-weight: 600; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; white-space: nowrap; }}
    ul {{ margin: 8px 0 0; padding-left: 20px; }}
    li {{ margin-bottom: 6px; font-size: 14px; }}
    footer {{ margin-top: 24px; padding-top: 12px; border-top: 1px solid #e5e7eb; font-size: 12px; color: #6b7280; }}
    @media print {{
      body {{ background: #ffffff; padding: 0; }}
      .sheet {{ border: none; padding: 0; }}
    }}
  </style>
</head>
<body>
  <div class="sheet">
    <header>
      <div>
        <h1>Security Incident Brief #{inc_id}</h1>
        <div class="meta">Device: {friendly_name} ({source_ip})</div>
      </div>
      <div class="meta">Status: {status_label} · Risk: {risk_tier} ({risk_score}/100)</div>
    </header>

    <h2>What Happened &amp; What HMG Did</h2>
    <div class="summary-box">{summary}</div>

    <h2>Timeline (UTC)</h2>
    <table>
      <thead>
        <tr>
          <th>Time (UTC)</th>
          <th>Activity</th>
        </tr>
      </thead>
      <tbody>
        {timeline_html}
      </tbody>
    </table>

    <h2>Recommended Next Steps</h2>
    <ul>
      {steps_html}
    </ul>

    <h2>For your IT person</h2>
    <table>
      <thead>
        <tr>
          <th>Time (UTC)</th>
          <th>Technical Event Detail</th>
        </tr>
      </thead>
      <tbody>
        {tech_html}
      </tbody>
    </table>

    <footer>
      Generated by HMG 3.0 Automated Honeypot Microsegmentation Gateway at {generated}.
    </footer>
  </div>
</body>
</html>
"""
