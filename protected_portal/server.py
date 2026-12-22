"""Zero-dependency MedCare Multispecialty Clinic EHR & Billing Portal."""

from __future__ import annotations

import copy
import csv
import io
import json
import os
import re
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8080

_PAY_PATH_RE = re.compile(r"^/api/patients/([A-Za-z0-9_-]+)/pay$")

_SEED_PATIENTS: list[dict[str, Any]] = [
    {
        "ref": "PAT-2041",
        "name": "Meera Krishnan",
        "age": 34,
        "phone_masked": "•••• 4821",
        "department": "Family Medicine",
        "visit": "Annual Physical & Vitals",
        "attending": "Dr. Ananya Rao",
        "balance": 1200,
        "status": "Paid",
        "invoice_id": "INV-2026-0841",
        "payer": "Self-Pay",
        "method": "UPI",
        "notes": "BP 118/76 mmHg, routine preventive panel reviewed. No medication changes advised.",
        "charges": [
            {"item": "Consultation — General Practice", "amount": 800},
            {"item": "Vitals & ECG Screening", "amount": 400},
        ],
    },
    {
        "ref": "PAT-2042",
        "name": "Rohan Deshmukh",
        "age": 9,
        "phone_masked": "•••• 1934",
        "department": "Pediatrics",
        "visit": "Immunization Booster",
        "attending": "Dr. Kavita Shetty",
        "balance": 1850,
        "status": "Pending Insurance",
        "invoice_id": "INV-2026-0842",
        "payer": "Star Health Classic",
        "method": "Insurance",
        "notes": "Scheduled booster administered in left deltoid. Observed 20 minutes; discharged stable.",
        "charges": [
            {"item": "Pediatric Consultation", "amount": 750},
            {"item": "Booster Vaccine Dose", "amount": 1100},
        ],
    },
    {
        "ref": "PAT-2043",
        "name": "Siddharth Nair",
        "age": 46,
        "phone_masked": "•••• 7702",
        "department": "Diagnostics",
        "visit": "Comprehensive Blood Panel",
        "attending": "Dr. Vivek Kulkarni",
        "balance": 2400,
        "status": "Paid",
        "invoice_id": "INV-2026-0843",
        "payer": "Self-Pay",
        "method": "Card",
        "notes": "Fasting venous sample collected at 08:25. CBC and HbA1c flagged for routine review.",
        "charges": [
            {"item": "CBC + HbA1c Package", "amount": 1600},
            {"item": "Phlebotomy & Report Fee", "amount": 800},
        ],
    },
    {
        "ref": "PAT-2044",
        "name": "Priya Subramanian",
        "age": 29,
        "phone_masked": "•••• 6048",
        "department": "Orthopedics",
        "visit": "Right Ankle Follow-Up",
        "attending": "Dr. Arvind Menon",
        "balance": 950,
        "status": "In Queue",
        "invoice_id": "INV-2026-0844",
        "payer": "Self-Pay",
        "method": "UPI",
        "notes": "Two-week review after Grade 1 sprain. Mild stiffness reported in mornings.",
        "charges": [
            {"item": "Ortho Follow-Up Visit", "amount": 700},
            {"item": "Compression Support Wrap", "amount": 250},
        ],
    },
    {
        "ref": "PAT-2045",
        "name": "Farhan Qureshi",
        "age": 52,
        "phone_masked": "•••• 3190",
        "department": "Cardiology",
        "visit": "Lipid Profile Review",
        "attending": "Dr. Vivek Kulkarni",
        "balance": 3200,
        "status": "Pending Insurance",
        "invoice_id": "INV-2026-0845",
        "payer": "HDFC Ergo Optima",
        "method": "Insurance",
        "notes": "LDL 148 mg/dL. Dietary counseling initiated; re-evaluate statin dosage in 8 weeks.",
        "charges": [
            {"item": "Cardiology Consultation", "amount": 1500},
            {"item": "Lipid Profile + ApoB Panel", "amount": 1700},
        ],
    },
    {
        "ref": "PAT-2046",
        "name": "Neha Chatterjee",
        "age": 38,
        "phone_masked": "•••• 8517",
        "department": "Endocrinology",
        "visit": "Thyroid Follow-Up",
        "attending": "Dr. Ananya Rao",
        "balance": 1450,
        "status": "Paid",
        "invoice_id": "INV-2026-0846",
        "payer": "Self-Pay",
        "method": "UPI",
        "notes": "TSH normalized to 2.4 mIU/L on current dose. Continue prescription for 90 days.",
        "charges": [
            {"item": "Endocrinology Review", "amount": 900},
            {"item": "Thyroid TSH Assay", "amount": 550},
        ],
    },
    {
        "ref": "PAT-2047",
        "name": "Karan Malhotra",
        "age": 41,
        "phone_masked": "•••• 2265",
        "department": "ENT",
        "visit": "Sinus Consultation",
        "attending": "Dr. Kavita Shetty",
        "balance": 850,
        "status": "In Queue",
        "invoice_id": "INV-2026-0847",
        "payer": "Self-Pay",
        "method": "Cash",
        "notes": "Intermittent nasal congestion for 10 days. Awaiting examination in Room 204.",
        "charges": [
            {"item": "ENT Consultation", "amount": 850},
        ],
    },
    {
        "ref": "PAT-2048",
        "name": "Lakshmi Narayanan",
        "age": 61,
        "phone_masked": "•••• 9304",
        "department": "Internal Medicine",
        "visit": "Diabetes Care Plan",
        "attending": "Dr. Arvind Menon",
        "balance": 1600,
        "status": "Paid",
        "invoice_id": "INV-2026-0848",
        "payer": "ICICI Lombard",
        "method": "Card",
        "notes": "HbA1c 6.8%. Foot exam normal; follow-up scheduled in three months.",
        "charges": [
            {"item": "Internal Medicine Visit", "amount": 950},
            {"item": "HbA1c Point-of-Care", "amount": 650},
        ],
    },
]

_SEED_LABS: list[dict[str, Any]] = [
    {
        "sample_id": "LAB-8812",
        "patient_ref": "PAT-2043",
        "patient_name": "Siddharth Nair",
        "test": "CBC (Complete Blood Count)",
        "ordered_by": "Dr. Vivek Kulkarni",
        "status": "Final",
        "collected_at": "08:25 IST",
        "preview": "WBC 6.4 ×10³/µL (Normal) · Hgb 14.2 g/dL (Normal) · Platelets 248 ×10³/µL (Normal).",
    },
    {
        "sample_id": "LAB-8813",
        "patient_ref": "PAT-2045",
        "patient_name": "Farhan Qureshi",
        "test": "Lipid Profile",
        "ordered_by": "Dr. Vivek Kulkarni",
        "status": "Reviewed",
        "collected_at": "09:10 IST",
        "preview": "Total Chol 218 mg/dL · LDL 148 mg/dL (Borderline High) · HDL 46 mg/dL · TG 152 mg/dL.",
    },
    {
        "sample_id": "LAB-8814",
        "patient_ref": "PAT-2048",
        "patient_name": "Lakshmi Narayanan",
        "test": "HbA1c",
        "ordered_by": "Dr. Arvind Menon",
        "status": "Final",
        "collected_at": "09:45 IST",
        "preview": "HbA1c 6.8% (51 mmol/mol) · Est. Avg Glucose 148 mg/dL. Stable vs prior quarter.",
    },
    {
        "sample_id": "LAB-8815",
        "patient_ref": "PAT-2046",
        "patient_name": "Neha Chatterjee",
        "test": "Thyroid Panel (TSH/FT4)",
        "ordered_by": "Dr. Ananya Rao",
        "status": "In Lab",
        "collected_at": "10:15 IST",
        "preview": "TSH 2.4 mIU/L (Normal) · Free T4 assay queued on Analyzer B; ETA 14:30 IST.",
    },
]

_SEED_APPOINTMENTS: list[dict[str, Any]] = [
    {
        "slot": "09:15",
        "patient_ref": "PAT-2041",
        "patient_name": "Meera Krishnan",
        "doctor": "Dr. Ananya Rao",
        "room": "Room 102",
        "visit": "Annual Physical & Vitals",
        "checkin": "Completed",
    },
    {
        "slot": "09:45",
        "patient_ref": "PAT-2042",
        "patient_name": "Rohan Deshmukh",
        "doctor": "Dr. Kavita Shetty",
        "room": "Room 108",
        "visit": "Immunization Booster",
        "checkin": "Checked Out",
    },
    {
        "slot": "10:30",
        "patient_ref": "PAT-2044",
        "patient_name": "Priya Subramanian",
        "doctor": "Dr. Arvind Menon",
        "room": "Room 201",
        "visit": "Right Ankle Follow-Up",
        "checkin": "Waiting",
    },
    {
        "slot": "11:00",
        "patient_ref": "PAT-2045",
        "patient_name": "Farhan Qureshi",
        "doctor": "Dr. Vivek Kulkarni",
        "room": "Room 105",
        "visit": "Lipid Profile Review",
        "checkin": "In Consultation",
    },
    {
        "slot": "11:30",
        "patient_ref": "PAT-2047",
        "patient_name": "Karan Malhotra",
        "doctor": "Dr. Kavita Shetty",
        "room": "Room 204",
        "visit": "Sinus Consultation",
        "checkin": "Arrived",
    },
    {
        "slot": "12:15",
        "patient_ref": "PAT-2048",
        "patient_name": "Lakshmi Narayanan",
        "doctor": "Dr. Arvind Menon",
        "room": "Room 201",
        "visit": "Diabetes Care Plan",
        "checkin": "Scheduled",
    },
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _build_invoice_from_patient(p: dict[str, Any]) -> dict[str, Any]:
    return {
        "invoice_id": p["invoice_id"],
        "patient_ref": p["ref"],
        "patient_name": p["name"],
        "department": p["department"],
        "payer": p["payer"],
        "method": p["method"],
        "amount": p["balance"],
        "status": p["status"],
    }


def _create_initial_store() -> dict[str, Any]:
    return {
        "patients": copy.deepcopy(_SEED_PATIENTS),
        "labs": copy.deepcopy(_SEED_LABS),
        "appointments": copy.deepcopy(_SEED_APPOINTMENTS),
        "next_pat_num": 2049,
        "next_inv_num": 849,
    }


PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Community Clinic Patient &amp; Billing Portal — MedCare Multispecialty Clinic</title>
  <style>
    :root {
      color-scheme: light;
      --canvas: #f5f5f7;
      --surface: #ffffff;
      --well: #f4f4f5;
      --hover: #f4f4f5;
      --border: #e4e4e7;
      --border-strong: #d4d4d8;
      --text: #09090b;
      --text-secondary: #3f3f46;
      --muted: #52525b;
      --cta-bg: #09090b;
      --cta-fg: #fafafa;
      --safe: #047857;
      --safe-bg: #ecfdf5;
      --safe-border: #a7f3d0;
      --warn: #92400e;
      --warn-bg: #fffbeb;
      --warn-border: #fde68a;
      --danger: #b91c1c;
      --danger-bg: #fef2f2;
      --danger-border: #fecaca;
      --font-sans: system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      --font-mono: ui-monospace, 'SFMono-Regular', Menlo, Monaco, Consolas, monospace;
    }

    * { box-sizing: border-box; }

    html, body {
      margin: 0;
      padding: 0;
      height: 100%;
      background: var(--canvas);
      color: var(--text);
      font-family: var(--font-sans);
      -webkit-font-smoothing: antialiased;
    }

    .app {
      display: flex;
      height: 100vh;
      width: 100vw;
      overflow: hidden;
    }

    /* Sidebar */
    .sidebar {
      width: 240px;
      flex-shrink: 0;
      background: var(--surface);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      z-index: 30;
    }

    .brand {
      height: 52px;
      padding: 0 14px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      gap: 9px;
      flex-shrink: 0;
    }

    .brand-mark {
      width: 24px;
      height: 24px;
      border: 1px solid var(--safe-border);
      border-radius: 5px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      color: var(--safe);
      background: var(--safe-bg);
      flex-shrink: 0;
    }

    .brand-text {
      min-width: 0;
      line-height: 1.25;
    }

    .brand-name {
      font-size: 13px;
      font-weight: 600;
      letter-spacing: -0.01em;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .brand-sub {
      font-family: var(--font-mono);
      font-size: 10px;
      color: var(--muted);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .nav {
      flex: 1;
      padding: 12px 10px;
      overflow-y: auto;
    }

    .nav-label {
      font-family: var(--font-mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      padding: 2px 10px 8px;
    }

    .nav-btn {
      width: 100%;
      height: 34px;
      padding: 0 10px;
      margin-bottom: 2px;
      border: 1px solid transparent;
      border-radius: 5px;
      background: transparent;
      color: var(--text-secondary);
      font-family: var(--font-sans);
      font-size: 12.5px;
      font-weight: 500;
      display: flex;
      align-items: center;
      justify-content: space-between;
      cursor: pointer;
      text-align: left;
    }

    .nav-btn:hover {
      background: var(--hover);
      color: var(--text);
    }

    .nav-btn.active {
      background: var(--cta-bg);
      color: var(--cta-fg);
    }

    .nav-count {
      font-family: var(--font-mono);
      font-size: 10px;
      font-variant-numeric: tabular-nums;
      opacity: 0.8;
    }

    .staff-card {
      padding: 12px 14px;
      border-top: 1px solid var(--border);
      background: var(--well);
      display: flex;
      align-items: center;
      gap: 10px;
      flex-shrink: 0;
    }

    .staff-avatar {
      width: 28px;
      height: 28px;
      border-radius: 5px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text);
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .staff-info {
      min-width: 0;
      line-height: 1.3;
    }

    .staff-name {
      font-size: 11.5px;
      font-weight: 600;
      color: var(--text);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .staff-meta {
      font-family: var(--font-mono);
      font-size: 10px;
      color: var(--muted);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    /* Main Column */
    .main {
      flex: 1;
      min-width: 0;
      display: flex;
      flex-direction: column;
      height: 100%;
    }

    /* Top Bar */
    .topbar {
      height: 52px;
      padding: 0 16px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-shrink: 0;
    }

    .topbar-left {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }

    .menu-btn {
      display: none;
      width: 30px;
      height: 30px;
      border: 1px solid var(--border);
      border-radius: 5px;
      background: var(--well);
      color: var(--text);
      align-items: center;
      justify-content: center;
      cursor: pointer;
      flex-shrink: 0;
    }

    .breadcrumb {
      font-size: 12.5px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .breadcrumb .crumb-root { color: var(--muted); font-weight: 500; }
    .breadcrumb .crumb-sep { color: var(--border-strong); margin: 0 6px; }
    .breadcrumb .crumb-curr { color: var(--text); font-weight: 600; }

    .topbar-right {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }

    .search-input {
      width: 210px;
      height: 32px;
      padding: 0 10px;
      border: 1px solid var(--border);
      border-radius: 5px;
      background: var(--well);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 12px;
      outline: none;
    }

    .search-input:focus {
      border-color: var(--text);
      background: var(--surface);
    }

    .btn-primary {
      height: 32px;
      padding: 0 12px;
      border: 1px solid var(--cta-bg);
      border-radius: 5px;
      background: var(--cta-bg);
      color: var(--cta-fg);
      font-family: var(--font-sans);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
    }

    .btn-primary:hover { opacity: 0.9; }
    .btn-primary:disabled { opacity: 0.5; cursor: not-allowed; }

    .btn-secondary {
      height: 32px;
      padding: 0 11px;
      border: 1px solid var(--border-strong);
      border-radius: 5px;
      background: var(--surface);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      white-space: nowrap;
    }

    .btn-secondary:hover { background: var(--hover); }

    .sync-pill {
      height: 32px;
      padding: 0 10px;
      border-radius: 5px;
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border: 1px solid var(--safe-border);
      background: var(--safe-bg);
      color: var(--safe);
      white-space: nowrap;
    }

    .sync-pill.offline {
      border-color: var(--danger-border);
      background: var(--danger-bg);
      color: var(--danger);
    }

    .dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: currentColor;
      flex-shrink: 0;
    }

    /* Offline Alert Banner */
    .offline-banner {
      display: none;
      width: 100%;
      padding: 10px 16px;
      background: var(--danger-bg);
      border-bottom: 1px solid var(--danger-border);
      color: var(--danger);
      font-size: 12.5px;
      font-weight: 600;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }

    .offline-banner.visible { display: flex; }

    /* Workspace */
    .content {
      flex: 1;
      overflow-y: auto;
      padding: 20px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .kpi-strip {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow: hidden;
    }

    .kpi {
      padding: 14px 18px;
      border-right: 1px solid var(--border);
    }

    .kpi:last-child { border-right: none; }

    .kpi-label {
      font-size: 11px;
      font-weight: 500;
      color: var(--muted);
      margin-bottom: 4px;
    }

    .kpi-value {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 20px;
      font-weight: 600;
      color: var(--text);
      line-height: 1.2;
    }

    .kpi-sub {
      font-size: 11px;
      color: var(--muted);
      margin-top: 2px;
    }

    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow: hidden;
      display: flex;
      flex-direction: column;
    }

    .panel-head {
      padding: 11px 16px;
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }

    .panel-title-group {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
    }

    .panel-title {
      font-size: 12.5px;
      font-weight: 600;
      letter-spacing: -0.01em;
    }

    .panel-meta {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--muted);
      font-variant-numeric: tabular-nums;
    }

    .filter-chips {
      display: flex;
      flex-wrap: wrap;
      gap: 5px;
    }

    .chip {
      height: 26px;
      padding: 0 9px;
      border-radius: 4px;
      border: 1px solid var(--border);
      background: var(--well);
      color: var(--text-secondary);
      font-size: 11px;
      font-weight: 500;
      cursor: pointer;
    }

    .chip:hover { border-color: var(--border-strong); color: var(--text); }

    .chip.active {
      background: var(--cta-bg);
      color: var(--cta-fg);
      border-color: var(--cta-bg);
    }

    .table-wrap { overflow-x: auto; }

    table {
      width: 100%;
      border-collapse: collapse;
      min-width: 760px;
      font-size: 13px;
    }

    thead th {
      text-align: left;
      padding: 9px 16px;
      font-family: var(--font-mono);
      font-size: 10px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      background: var(--well);
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }

    tbody td {
      padding: 11px 16px;
      border-bottom: 1px solid var(--border);
      color: var(--text-secondary);
      vertical-align: middle;
    }

    tbody tr:last-child td { border-bottom: none; }

    tbody tr.clickable { cursor: pointer; }
    tbody tr.clickable:hover { background: var(--hover); }

    .mono {
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
      font-size: 12px;
      color: var(--text);
    }

    .cell-main {
      color: var(--text);
      font-weight: 500;
      font-size: 13px;
    }

    .cell-sub {
      font-family: var(--font-mono);
      font-size: 10.5px;
      color: var(--muted);
      margin-top: 1px;
    }

    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 500;
      border: 1px solid var(--border);
      background: var(--well);
      color: var(--text-secondary);
      white-space: nowrap;
    }

    .badge.ok {
      color: var(--safe);
      border-color: var(--safe-border);
      background: var(--safe-bg);
    }

    .badge.warn {
      color: var(--warn);
      border-color: var(--warn-border);
      background: var(--warn-bg);
    }

    .badge-dot {
      width: 5px;
      height: 5px;
      border-radius: 50%;
      background: currentColor;
    }

    .empty-row td {
      text-align: center;
      color: var(--muted);
      padding: 28px 16px;
      font-size: 12.5px;
    }

    /* Footer */
    .footer {
      height: 34px;
      padding: 0 16px;
      background: var(--surface);
      border-top: 1px solid var(--border);
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--muted);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-shrink: 0;
    }

    /* Drawer & Modal */
    .overlay {
      display: none;
      position: fixed;
      inset: 0;
      background: rgba(9, 9, 11, 0.35);
      z-index: 40;
    }

    .overlay.open { display: block; }

    .drawer {
      position: fixed;
      top: 0;
      right: 0;
      bottom: 0;
      width: 440px;
      max-width: 100vw;
      background: var(--surface);
      border-left: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      transform: translateX(100%);
      transition: transform 150ms ease-out;
      z-index: 50;
    }

    .drawer.open { transform: translateX(0); }

    .drawer-head {
      height: 52px;
      padding: 0 18px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-shrink: 0;
    }

    .drawer-title {
      font-size: 13.5px;
      font-weight: 600;
    }

    .drawer-body {
      flex: 1;
      overflow-y: auto;
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .drawer-foot {
      padding: 12px 18px;
      border-top: 1px solid var(--border);
      background: var(--well);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-shrink: 0;
    }

    .icon-btn {
      width: 28px;
      height: 28px;
      border: 1px solid var(--border);
      border-radius: 5px;
      background: var(--well);
      color: var(--text-secondary);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }

    .icon-btn:hover { color: var(--text); border-color: var(--border-strong); }

    .detail-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
      padding: 12px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: var(--well);
    }

    .detail-label {
      font-family: var(--font-mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-bottom: 2px;
    }

    .detail-val {
      font-size: 12.5px;
      color: var(--text);
      font-weight: 500;
    }

    .section-title {
      font-family: var(--font-mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 6px;
    }

    .notes-box {
      padding: 11px 12px;
      border: 1px solid var(--border);
      border-radius: 6px;
      font-size: 12.5px;
      line-height: 1.5;
      color: var(--text-secondary);
      background: var(--surface);
    }

    .charges-box {
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow: hidden;
    }

    .charge-row {
      padding: 9px 12px;
      display: flex;
      justify-content: space-between;
      gap: 10px;
      font-size: 12.5px;
      border-bottom: 1px solid var(--border);
    }

    .charge-row:last-child { border-bottom: none; }
    .charge-row.total { background: var(--well); font-weight: 600; color: var(--text); }

    /* Modal */
    .modal-wrap {
      display: none;
      position: fixed;
      inset: 0;
      z-index: 60;
      align-items: center;
      justify-content: center;
      padding: 16px;
      background: rgba(9, 9, 11, 0.35);
    }

    .modal-wrap.open { display: flex; }

    .modal {
      width: 100%;
      max-width: 460px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow: hidden;
    }

    .modal-body {
      padding: 16px 18px;
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
    }

    .field { display: flex; flex-direction: column; gap: 4px; }
    .field.full { grid-column: 1 / -1; }

    .field label {
      font-size: 11px;
      font-weight: 500;
      color: var(--text-secondary);
    }

    .field input, .field select {
      height: 34px;
      padding: 0 10px;
      border: 1px solid var(--border-strong);
      border-radius: 5px;
      background: var(--surface);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 12.5px;
      outline: none;
    }

    .field input:focus, .field select:focus {
      border-color: var(--text);
    }

    .form-error {
      grid-column: 1 / -1;
      font-size: 11.5px;
      color: var(--danger);
      display: none;
    }

    .form-error.visible { display: block; }

    .modal-foot {
      padding: 12px 18px;
      border-top: 1px solid var(--border);
      background: var(--well);
      display: flex;
      justify-content: flex-end;
      gap: 8px;
    }

    .lab-preview-box {
      border-top: 1px solid var(--border);
      background: var(--well);
      padding: 12px 16px;
      font-family: var(--font-mono);
      font-size: 11.5px;
      color: var(--text);
      display: none;
    }

    .lab-preview-box.visible { display: block; }

    @media (max-width: 860px) {
      .sidebar {
        position: fixed;
        top: 0;
        left: 0;
        bottom: 0;
        transform: translateX(-100%);
        transition: transform 150ms ease-out;
      }
      .sidebar.open { transform: translateX(0); }
      .menu-btn { display: inline-flex; }
      .search-input { width: 130px; }
      .kpi-strip { grid-template-columns: 1fr; }
      .kpi { border-right: none; border-bottom: 1px solid var(--border); }
      .kpi:last-child { border-bottom: none; }
      .content { padding: 14px; }
      .sync-text { display: none; }
    }
  </style>
</head>
<body>
  <div class="app">
    <div id="backdrop" class="overlay"></div>

    <aside id="sidebar" class="sidebar" aria-label="Clinic navigation">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg width="13" height="13" viewBox="0 0 12 12" fill="none">
            <path d="M6 1.5V10.5M1.5 6H10.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="square" />
          </svg>
        </span>
        <div class="brand-text">
          <div class="brand-name">MedCare Multispecialty Clinic</div>
          <div class="brand-sub">Indiranagar · Clinic ID #MC-042</div>
        </div>
      </div>

      <nav class="nav">
        <div class="nav-label">Workspace</div>
        <button type="button" class="nav-btn active" data-tab="queue">
          <span>Patient Queue</span>
          <span id="nav-count-queue" class="nav-count">8</span>
        </button>
        <button type="button" class="nav-btn" data-tab="billing">
          <span>Billing Ledger</span>
          <span id="nav-count-billing" class="nav-count">8</span>
        </button>
        <button type="button" class="nav-btn" data-tab="labs">
          <span>Lab Results</span>
          <span id="nav-count-labs" class="nav-count">4</span>
        </button>
        <button type="button" class="nav-btn" data-tab="appointments">
          <span>Appointments</span>
          <span id="nav-count-appointments" class="nav-count">6</span>
        </button>
      </nav>

      <div class="staff-card">
        <span class="staff-avatar" aria-hidden="true">AR</span>
        <div class="staff-info">
          <div class="staff-name">Dr. Ananya Rao · Billing Admin</div>
          <div class="staff-meta">Shift: 09:00–18:00</div>
        </div>
      </div>
    </aside>

    <div class="main">
      <header class="topbar">
        <div class="topbar-left">
          <button id="menu-btn" type="button" class="menu-btn" aria-label="Toggle navigation">
            <svg width="14" height="14" viewBox="0 0 14 14" fill="none">
              <path d="M2 3.5H12M2 7H12M2 10.5H12" stroke="currentColor" stroke-width="1.4" stroke-linecap="square" />
            </svg>
          </button>
          <div class="breadcrumb">
            <span class="crumb-root">Billing Desk</span>
            <span class="crumb-sep">/</span>
            <span id="crumb-curr" class="crumb-curr">Patient Queue</span>
          </div>
        </div>

        <div class="topbar-right">
          <input
            id="search-input"
            type="search"
            class="search-input"
            placeholder="Search patient, ref, doctor..."
            aria-label="Search records"
          />
          <button id="open-checkin-btn" type="button" class="btn-primary">+ New Check-In</button>
          <div id="sync-pill" class="sync-pill" role="status" aria-live="polite">
            <span class="dot"></span>
            <span id="sync-text" class="sync-text">Connected</span>
          </div>
        </div>
      </header>

      <div id="offline-banner" class="offline-banner" role="alert">
        <span class="dot"></span>
        <span>Unable to reach MedCare Server — network connection lost or blocked by security policy.</span>
      </div>

      <main class="content">
        <section class="kpi-strip" aria-label="Daily clinic metrics">
          <div class="kpi">
            <div class="kpi-label">Patients Today</div>
            <div id="kpi-patients" class="kpi-value">8</div>
            <div class="kpi-sub">Active &amp; completed encounters</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Collected Today</div>
            <div id="kpi-collected" class="kpi-value">₹6,650</div>
            <div class="kpi-sub">Settled UPI, card &amp; cash invoices</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Pending Insurance</div>
            <div id="kpi-pending" class="kpi-value">2</div>
            <div class="kpi-sub">Awaiting payer pre-authorization</div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head">
            <div class="panel-title-group">
              <div id="panel-title" class="panel-title">Today's Patient Queue</div>
              <span id="row-count" class="panel-meta">8 records</span>
            </div>
            <div id="panel-controls"></div>
          </div>
          <div class="table-wrap">
            <table>
              <thead id="table-head"></thead>
              <tbody id="table-body"></tbody>
            </table>
          </div>
          <div id="lab-preview-box" class="lab-preview-box"></div>
        </section>
      </main>

      <footer class="footer">
        <span>MedCare Multispecialty Clinic · Indiranagar · #MC-042</span>
        <span id="last-sync">Last synced: connecting...</span>
      </footer>
    </div>
  </div>

  <!-- Patient & Invoice Drawer -->
  <div id="drawer-overlay" class="overlay"></div>
  <aside id="patient-drawer" class="drawer" role="dialog" aria-modal="true" aria-label="Patient and invoice details">
    <div class="drawer-head">
      <div>
        <div id="drawer-title" class="drawer-title">Patient Details</div>
        <div id="drawer-subtitle" class="cell-sub"></div>
      </div>
      <button id="drawer-close" type="button" class="icon-btn" aria-label="Close drawer">✕</button>
    </div>
    <div id="drawer-body" class="drawer-body"></div>
    <div id="drawer-foot" class="drawer-foot"></div>
  </aside>

  <!-- New Check-In Modal -->
  <div id="checkin-modal" class="modal-wrap" role="dialog" aria-modal="true" aria-label="New patient check-in">
    <form id="checkin-form" class="modal">
      <div class="drawer-head">
        <div class="drawer-title">New Patient Check-In</div>
        <button id="modal-close" type="button" class="icon-btn" aria-label="Close modal">✕</button>
      </div>
      <div class="modal-body">
        <div class="field full">
          <label for="ci-name">Full Name</label>
          <input id="ci-name" type="text" required placeholder="e.g. Aisha Kapoor" />
        </div>
        <div class="field">
          <label for="ci-age">Age</label>
          <input id="ci-age" type="number" min="0" max="120" required value="32" />
        </div>
        <div class="field">
          <label for="ci-phone">Phone (Last 4 Digits)</label>
          <input id="ci-phone" type="text" maxlength="4" pattern="[0-9]{4}" required placeholder="4821" />
        </div>
        <div class="field">
          <label for="ci-dept">Department</label>
          <select id="ci-dept">
            <option>Family Medicine</option>
            <option>Internal Medicine</option>
            <option>Pediatrics</option>
            <option>Cardiology</option>
            <option>Orthopedics</option>
            <option>Endocrinology</option>
            <option>ENT</option>
            <option>Diagnostics</option>
          </select>
        </div>
        <div class="field">
          <label for="ci-doctor">Attending Doctor</label>
          <select id="ci-doctor">
            <option>Dr. Ananya Rao</option>
            <option>Dr. Kavita Shetty</option>
            <option>Dr. Vivek Kulkarni</option>
            <option>Dr. Arvind Menon</option>
          </select>
        </div>
        <div class="field">
          <label for="ci-visit">Visit Reason</label>
          <input id="ci-visit" type="text" required placeholder="Consultation" />
        </div>
        <div class="field">
          <label for="ci-fee">Estimated Fee (₹)</label>
          <input id="ci-fee" type="number" min="100" step="50" required value="900" />
        </div>
        <div id="ci-error" class="form-error"></div>
      </div>
      <div class="modal-foot">
        <button id="modal-cancel" type="button" class="btn-secondary">Cancel</button>
        <button id="modal-submit" type="submit" class="btn-primary">Add to Queue</button>
      </div>
    </form>
  </div>

  <script>
    let patients = [];
    let invoices = [];
    let labs = [];
    let appointments = [];
    let activeTab = 'queue';
    let statusFilter = 'All';
    let searchTerm = '';
    let selectedPatientRef = null;
    let selectedLabId = null;

    const sidebar = document.getElementById('sidebar');
    const backdrop = document.getElementById('backdrop');
    const menuBtn = document.getElementById('menu-btn');
    const navBtns = document.querySelectorAll('.nav-btn');
    const crumbCurr = document.getElementById('crumb-curr');
    const panelTitle = document.getElementById('panel-title');
    const panelControls = document.getElementById('panel-controls');
    const rowCount = document.getElementById('row-count');
    const tableHead = document.getElementById('table-head');
    const tableBody = document.getElementById('table-body');
    const labPreviewBox = document.getElementById('lab-preview-box');
    const searchInput = document.getElementById('search-input');

    const kpiPatients = document.getElementById('kpi-patients');
    const kpiCollected = document.getElementById('kpi-collected');
    const kpiPending = document.getElementById('kpi-pending');

    const syncPill = document.getElementById('sync-pill');
    const syncText = document.getElementById('sync-text');
    const offlineBanner = document.getElementById('offline-banner');
    const lastSync = document.getElementById('last-sync');

    const drawerOverlay = document.getElementById('drawer-overlay');
    const patientDrawer = document.getElementById('patient-drawer');
    const drawerTitle = document.getElementById('drawer-title');
    const drawerSubtitle = document.getElementById('drawer-subtitle');
    const drawerBody = document.getElementById('drawer-body');
    const drawerFoot = document.getElementById('drawer-foot');

    const checkinModal = document.getElementById('checkin-modal');
    const checkinForm = document.getElementById('checkin-form');
    const ciError = document.getElementById('ci-error');
    const modalSubmit = document.getElementById('modal-submit');

    function escapeHtml(val) {
      return String(val == null ? '' : val)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    }

    function formatInr(amount) {
      return '₹' + Number(amount || 0).toLocaleString('en-IN');
    }

    function badgeHtml(status) {
      const cls =
        status === 'Paid' || status === 'Final' || status === 'Reviewed' || status === 'Completed' || status === 'Checked Out'
          ? 'badge ok'
          : status === 'Pending Insurance' || status === 'In Lab' || status === 'Waiting'
            ? 'badge warn'
            : 'badge';
      return '<span class="' + cls + '"><span class="badge-dot"></span>' + escapeHtml(status) + '</span>';
    }

    function updateMetrics() {
      kpiPatients.textContent = String(patients.length);
      const collected = patients
        .filter((p) => p.status === 'Paid')
        .reduce((sum, p) => sum + Number(p.balance || 0), 0);
      const pending = patients.filter((p) => p.status === 'Pending Insurance').length;
      kpiCollected.textContent = formatInr(collected);
      kpiPending.textContent = String(pending);

      document.getElementById('nav-count-queue').textContent = String(patients.length);
      document.getElementById('nav-count-billing').textContent = String(invoices.length);
      document.getElementById('nav-count-labs').textContent = String(labs.length);
      document.getElementById('nav-count-appointments').textContent = String(appointments.length);
    }

    function renderControls() {
      if (activeTab === 'queue') {
        const filters = ['All', 'In Queue', 'Pending Insurance', 'Paid'];
        panelControls.innerHTML =
          '<div class="filter-chips">' +
          filters.map((f) =>
            '<button type="button" class="chip' + (statusFilter === f ? ' active' : '') + '" data-status="' + escapeHtml(f) + '">' + escapeHtml(f) + '</button>'
          ).join('') +
          '</div>';
        panelControls.querySelectorAll('.chip').forEach((chip) => {
          chip.addEventListener('click', () => {
            statusFilter = chip.getAttribute('data-status') || 'All';
            render();
          });
        });
      } else if (activeTab === 'billing') {
        panelControls.innerHTML = '<a href="/api/billing/export" class="btn-secondary">Export CSV</a>';
      } else {
        panelControls.innerHTML = '';
      }
    }

    function render() {
      const q = searchTerm.trim().toLowerCase();
      renderControls();
      labPreviewBox.classList.remove('visible');

      if (activeTab === 'queue') {
        crumbCurr.textContent = 'Patient Queue';
        panelTitle.textContent = "Today's Patient Queue";
        tableHead.innerHTML =
          '<tr><th>Patient</th><th>Department</th><th>Visit Reason</th><th>Attending</th><th>Balance</th><th>Status</th></tr>';
        const rows = patients.filter((p) => {
          if (statusFilter !== 'All' && p.status !== statusFilter) return false;
          if (!q) return true;
          return [p.ref, p.name, p.department, p.visit, p.attending, p.status]
            .some((v) => String(v || '').toLowerCase().includes(q));
        });
        rowCount.textContent = rows.length + (rows.length === 1 ? ' record' : ' records');
        if (rows.length === 0) {
          tableBody.innerHTML = '<tr class="empty-row"><td colspan="6">No matching patients found.</td></tr>';
          return;
        }
        tableBody.innerHTML = rows.map((p) => (
          '<tr class="clickable" data-ref="' + escapeHtml(p.ref) + '">' +
            '<td><div class="cell-main">' + escapeHtml(p.name) + '</div><div class="cell-sub">' + escapeHtml(p.ref) + ' · ' + escapeHtml(p.age) + 'y · ' + escapeHtml(p.phone_masked) + '</div></td>' +
            '<td>' + escapeHtml(p.department) + '</td>' +
            '<td>' + escapeHtml(p.visit) + '</td>' +
            '<td>' + escapeHtml(p.attending) + '</td>' +
            '<td class="mono">' + escapeHtml(formatInr(p.balance)) + '</td>' +
            '<td>' + badgeHtml(p.status) + '</td>' +
          '</tr>'
        )).join('');
        tableBody.querySelectorAll('tr.clickable').forEach((tr) => {
          tr.addEventListener('click', () => openDrawer(tr.getAttribute('data-ref')));
        });
        return;
      }

      if (activeTab === 'billing') {
        crumbCurr.textContent = 'Billing Ledger';
        panelTitle.textContent = 'Billing Ledger & Invoices';
        tableHead.innerHTML =
          '<tr><th>Invoice ID</th><th>Patient</th><th>Payer / Provider</th><th>Method</th><th>Amount</th><th>Status</th></tr>';
        const rows = invoices.filter((inv) => {
          if (!q) return true;
          return [inv.invoice_id, inv.patient_ref, inv.patient_name, inv.payer, inv.method, inv.status]
            .some((v) => String(v || '').toLowerCase().includes(q));
        });
        rowCount.textContent = rows.length + (rows.length === 1 ? ' invoice' : ' invoices');
        if (rows.length === 0) {
          tableBody.innerHTML = '<tr class="empty-row"><td colspan="6">No matching invoices found.</td></tr>';
          return;
        }
        tableBody.innerHTML = rows.map((inv) => (
          '<tr class="clickable" data-ref="' + escapeHtml(inv.patient_ref) + '">' +
            '<td class="mono">' + escapeHtml(inv.invoice_id) + '</td>' +
            '<td><div class="cell-main">' + escapeHtml(inv.patient_name) + '</div><div class="cell-sub">' + escapeHtml(inv.patient_ref) + '</div></td>' +
            '<td>' + escapeHtml(inv.payer) + '</td>' +
            '<td class="mono">' + escapeHtml(inv.method) + '</td>' +
            '<td class="mono">' + escapeHtml(formatInr(inv.amount)) + '</td>' +
            '<td>' + badgeHtml(inv.status) + '</td>' +
          '</tr>'
        )).join('');
        tableBody.querySelectorAll('tr.clickable').forEach((tr) => {
          tr.addEventListener('click', () => openDrawer(tr.getAttribute('data-ref')));
        });
        return;
      }

      if (activeTab === 'labs') {
        crumbCurr.textContent = 'Lab Results';
        panelTitle.textContent = 'Diagnostic Lab Orders';
        tableHead.innerHTML =
          '<tr><th>Sample ID</th><th>Patient</th><th>Order</th><th>Ordered By</th><th>Collected</th><th>Status</th></tr>';
        const rows = labs.filter((l) => {
          if (!q) return true;
          return [l.sample_id, l.patient_ref, l.patient_name, l.test, l.ordered_by, l.status]
            .some((v) => String(v || '').toLowerCase().includes(q));
        });
        rowCount.textContent = rows.length + (rows.length === 1 ? ' order' : ' orders');
        if (rows.length === 0) {
          tableBody.innerHTML = '<tr class="empty-row"><td colspan="6">No matching lab orders found.</td></tr>';
          return;
        }
        tableBody.innerHTML = rows.map((l) => (
          '<tr class="clickable" data-lab="' + escapeHtml(l.sample_id) + '">' +
            '<td class="mono">' + escapeHtml(l.sample_id) + '</td>' +
            '<td><div class="cell-main">' + escapeHtml(l.patient_name) + '</div><div class="cell-sub">' + escapeHtml(l.patient_ref) + '</div></td>' +
            '<td>' + escapeHtml(l.test) + '</td>' +
            '<td>' + escapeHtml(l.ordered_by) + '</td>' +
            '<td class="mono">' + escapeHtml(l.collected_at) + '</td>' +
            '<td>' + badgeHtml(l.status) + '</td>' +
          '</tr>'
        )).join('');
        tableBody.querySelectorAll('tr.clickable').forEach((tr) => {
          tr.addEventListener('click', () => {
            selectedLabId = tr.getAttribute('data-lab');
            const found = labs.find((x) => x.sample_id === selectedLabId);
            if (found) {
              labPreviewBox.textContent = found.sample_id + ' · ' + found.test + ' — ' + found.preview;
              labPreviewBox.classList.add('visible');
            }
          });
        });
        const existing = labs.find((x) => x.sample_id === selectedLabId);
        if (existing) {
          labPreviewBox.textContent = existing.sample_id + ' · ' + existing.test + ' — ' + existing.preview;
          labPreviewBox.classList.add('visible');
        }
        return;
      }

      crumbCurr.textContent = 'Appointments';
      panelTitle.textContent = "Today's Doctor Schedule";
      tableHead.innerHTML =
        '<tr><th>Time</th><th>Patient</th><th>Attending Doctor</th><th>Room</th><th>Visit</th><th>Check-In</th></tr>';
      const rows = appointments.filter((a) => {
        if (!q) return true;
        return [a.slot, a.patient_ref, a.patient_name, a.doctor, a.room, a.visit, a.checkin]
          .some((v) => String(v || '').toLowerCase().includes(q));
      });
      rowCount.textContent = rows.length + (rows.length === 1 ? ' slot' : ' slots');
      if (rows.length === 0) {
        tableBody.innerHTML = '<tr class="empty-row"><td colspan="6">No matching appointments found.</td></tr>';
        return;
      }
      tableBody.innerHTML = rows.map((a) => (
        '<tr>' +
          '<td class="mono">' + escapeHtml(a.slot) + '</td>' +
          '<td><div class="cell-main">' + escapeHtml(a.patient_name) + '</div><div class="cell-sub">' + escapeHtml(a.patient_ref) + '</div></td>' +
          '<td>' + escapeHtml(a.doctor) + '</td>' +
          '<td class="mono">' + escapeHtml(a.room) + '</td>' +
          '<td>' + escapeHtml(a.visit) + '</td>' +
          '<td>' + badgeHtml(a.checkin) + '</td>' +
        '</tr>'
      )).join('');
    }

    function openDrawer(ref) {
      const p = patients.find((x) => x.ref === ref);
      if (!p) return;
      selectedPatientRef = p.ref;
      drawerTitle.textContent = p.name;
      drawerSubtitle.textContent = p.ref + ' · ' + p.invoice_id;
      const chargesHtml = (p.charges || []).map((c) => (
        '<div class="charge-row"><span>' + escapeHtml(c.item) + '</span><span class="mono">' + escapeHtml(formatInr(c.amount)) + '</span></div>'
      )).join('');
      drawerBody.innerHTML =
        '<div class="detail-grid">' +
          '<div><div class="detail-label">Age / Contact</div><div class="detail-val">' + escapeHtml(p.age) + ' yrs · ' + escapeHtml(p.phone_masked) + '</div></div>' +
          '<div><div class="detail-label">Status</div><div class="detail-val">' + badgeHtml(p.status) + '</div></div>' +
          '<div><div class="detail-label">Department</div><div class="detail-val">' + escapeHtml(p.department) + '</div></div>' +
          '<div><div class="detail-label">Attending</div><div class="detail-val">' + escapeHtml(p.attending) + '</div></div>' +
          '<div><div class="detail-label">Payer</div><div class="detail-val">' + escapeHtml(p.payer) + '</div></div>' +
          '<div><div class="detail-label">Payment Method</div><div class="detail-val">' + escapeHtml(p.method) + '</div></div>' +
        '</div>' +
        '<div><div class="section-title">Visit Notes</div><div class="notes-box">' + escapeHtml(p.notes || 'Pending clinical examination notes.') + '</div></div>' +
        '<div><div class="section-title">Itemized Charges</div><div class="charges-box">' + chargesHtml +
          '<div class="charge-row total"><span>Total Balance</span><span class="mono">' + escapeHtml(formatInr(p.balance)) + '</span></div>' +
        '</div></div>';

      if (p.status === 'Paid') {
        drawerFoot.innerHTML = '<span class="panel-meta">Invoice settled via ' + escapeHtml(p.method) + '</span><button type="button" class="btn-secondary" id="drawer-done">Close</button>';
        document.getElementById('drawer-done').addEventListener('click', closeDrawer);
      } else {
        drawerFoot.innerHTML = '<span class="mono">' + escapeHtml(formatInr(p.balance)) + ' due</span><button type="button" class="btn-primary" id="mark-paid-btn">Mark Paid</button>';
        document.getElementById('mark-paid-btn').addEventListener('click', () => markPatientPaid(p.ref));
      }

      drawerOverlay.classList.add('open');
      patientDrawer.classList.add('open');
    }

    function closeDrawer() {
      selectedPatientRef = null;
      drawerOverlay.classList.remove('open');
      patientDrawer.classList.remove('open');
    }

    async function markPatientPaid(ref) {
      const btn = document.getElementById('mark-paid-btn');
      if (btn) btn.disabled = true;
      try {
        const res = await fetch('/api/patients/' + encodeURIComponent(ref) + '/pay', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ method: 'UPI' }),
        });
        if (!res.ok) throw new Error('Payment update failed');
        await loadAllData();
        openDrawer(ref);
      } catch {
        if (btn) btn.disabled = false;
      }
    }

    async function loadAllData() {
      const [pRes, iRes, lRes, aRes] = await Promise.all([
        fetch('/api/patients', { cache: 'no-store' }),
        fetch('/api/invoices', { cache: 'no-store' }),
        fetch('/api/labs', { cache: 'no-store' }),
        fetch('/api/appointments', { cache: 'no-store' }),
      ]);
      if (pRes.ok) patients = await pRes.json();
      if (iRes.ok) invoices = await iRes.json();
      if (lRes.ok) labs = await lRes.json();
      if (aRes.ok) appointments = await aRes.json();
      updateMetrics();
      render();
    }

    function openCheckinModal() {
      ciError.classList.remove('visible');
      checkinForm.reset();
      document.getElementById('ci-age').value = '32';
      document.getElementById('ci-fee').value = '900';
      checkinModal.classList.add('open');
      document.getElementById('ci-name').focus();
    }

    function closeCheckinModal() {
      checkinModal.classList.remove('open');
    }

    checkinForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      ciError.classList.remove('visible');
      modalSubmit.disabled = true;
      const payload = {
        name: document.getElementById('ci-name').value.trim(),
        age: Number(document.getElementById('ci-age').value),
        phone_last4: document.getElementById('ci-phone').value.trim(),
        department: document.getElementById('ci-dept').value,
        attending: document.getElementById('ci-doctor').value,
        visit: document.getElementById('ci-visit').value.trim(),
        balance: Number(document.getElementById('ci-fee').value),
      };
      try {
        const res = await fetch('/api/patients', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) {
          ciError.textContent = data.detail || 'Could not create check-in.';
          ciError.classList.add('visible');
          return;
        }
        closeCheckinModal();
        activeTab = 'queue';
        statusFilter = 'All';
        navBtns.forEach((b) => b.classList.toggle('active', b.getAttribute('data-tab') === 'queue'));
        await loadAllData();
      } catch {
        ciError.textContent = 'Unable to reach MedCare Server.';
        ciError.classList.add('visible');
      } finally {
        modalSubmit.disabled = false;
      }
    });

    navBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        activeTab = btn.getAttribute('data-tab') || 'queue';
        navBtns.forEach((b) => b.classList.toggle('active', b === btn));
        render();
        sidebar.classList.remove('open');
        backdrop.classList.remove('open');
      });
    });

    searchInput.addEventListener('input', (e) => {
      searchTerm = e.target.value || '';
      render();
    });

    menuBtn.addEventListener('click', () => {
      const open = !sidebar.classList.contains('open');
      sidebar.classList.toggle('open', open);
      backdrop.classList.toggle('open', open);
    });
    backdrop.addEventListener('click', () => {
      sidebar.classList.remove('open');
      backdrop.classList.remove('open');
    });

    document.getElementById('drawer-close').addEventListener('click', closeDrawer);
    drawerOverlay.addEventListener('click', closeDrawer);
    document.getElementById('open-checkin-btn').addEventListener('click', openCheckinModal);
    document.getElementById('modal-close').addEventListener('click', closeCheckinModal);
    document.getElementById('modal-cancel').addEventListener('click', closeCheckinModal);
    checkinModal.addEventListener('click', (e) => {
      if (e.target === checkinModal) closeCheckinModal();
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeDrawer();
        closeCheckinModal();
      }
    });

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
        syncPill.classList.remove('offline');
        offlineBanner.classList.remove('visible');
        syncText.textContent = 'Connected';
        const stamp = data.timestamp ? new Date(data.timestamp).toLocaleTimeString() : new Date().toLocaleTimeString();
        lastSync.textContent = 'Last synced: ' + stamp;
      } catch {
        syncPill.classList.add('offline');
        offlineBanner.classList.add('visible');
        syncText.textContent = 'Disconnected';
        lastSync.textContent = 'Last synced: offline';
      } finally {
        clearTimeout(timer);
      }
    }

    loadAllData().catch(() => {});
    pollHeartbeat();
    setInterval(pollHeartbeat, 1500);
  </script>
</body>
</html>
"""


class ClinicPortalHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the MedCare EHR portal and live in-memory JSON APIs."""

    def _send_json(self, status_code: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            return None
        if length <= 0:
            return {}
        if length > 65536:
            return None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        return parsed if isinstance(parsed, dict) else None

    def _store_and_lock(self) -> tuple[dict[str, Any], threading.Lock]:
        return self.server.portal_store, self.server.store_lock  # type: ignore[attr-defined]

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]

        if path == "/api/heartbeat":
            self._send_json(
                200,
                {
                    "status": "online",
                    "server": "Clinic Billing Server",
                    "timestamp": _utc_now_iso(),
                },
            )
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

        store, lock = self._store_and_lock()

        if path == "/api/patients":
            with lock:
                self._send_json(200, copy.deepcopy(store["patients"]))
            return

        if path == "/api/invoices":
            with lock:
                invoices = [_build_invoice_from_patient(p) for p in store["patients"]]
            self._send_json(200, invoices)
            return

        if path == "/api/labs":
            with lock:
                self._send_json(200, copy.deepcopy(store["labs"]))
            return

        if path == "/api/appointments":
            with lock:
                self._send_json(200, copy.deepcopy(store["appointments"]))
            return

        if path == "/api/billing/export":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "invoice_id",
                    "patient_ref",
                    "patient_name",
                    "department",
                    "payer",
                    "method",
                    "amount_inr",
                    "status",
                ]
            )
            with lock:
                for p in store["patients"]:
                    writer.writerow(
                        [
                            p["invoice_id"],
                            p["ref"],
                            p["name"],
                            p["department"],
                            p["payer"],
                            p["method"],
                            p["balance"],
                            p["status"],
                        ]
                    )
            body = buf.getvalue().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header(
                "Content-Disposition",
                'attachment; filename="medcare-billing-ledger.csv"',
            )
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/admin":
            self._send_json(
                200,
                {
                    "clinic_id": "MC-042",
                    "clinic_name": "MedCare Multispecialty Clinic",
                    "ehr_version": "2.4.8",
                    "db_host": "medcare-pg-01.internal:5432",
                    "db_name": "medcare_billing_prod",
                    "active_sessions": 4,
                    "backup_schedule": "02:00 IST daily (encrypted snapshot)",
                    "region": "ap-south-1-local",
                    "uptime_status": "healthy",
                    "timestamp": _utc_now_iso(),
                },
            )
            return

        self._send_json(404, {"detail": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        store, lock = self._store_and_lock()

        if path == "/api/patients":
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"detail": "Invalid JSON body"})
                return
            name = str(body.get("name") or "").strip()
            if not name:
                self._send_json(400, {"detail": "Patient name is required"})
                return
            try:
                age = int(body.get("age", 30))
                balance = int(float(body.get("balance", 900)))
            except (TypeError, ValueError):
                self._send_json(400, {"detail": "Age and balance must be numeric"})
                return
            if age < 0 or age > 120 or balance < 0:
                self._send_json(400, {"detail": "Invalid age or balance"})
                return

            last4 = str(body.get("phone_last4") or "0000").strip()
            if not re.fullmatch(r"\d{4}", last4):
                last4 = "0000"
            department = str(body.get("department") or "Family Medicine").strip()
            attending = str(body.get("attending") or "Dr. Ananya Rao").strip()
            visit = str(body.get("visit") or "Consultation").strip()

            with lock:
                ref = f"PAT-{store['next_pat_num']}"
                invoice_id = f"INV-2026-{store['next_inv_num']:04d}"
                store["next_pat_num"] += 1
                store["next_inv_num"] += 1
                patient = {
                    "ref": ref,
                    "name": name,
                    "age": age,
                    "phone_masked": f"•••• {last4}",
                    "department": department,
                    "visit": visit,
                    "attending": attending,
                    "balance": balance,
                    "status": "In Queue",
                    "invoice_id": invoice_id,
                    "payer": "Self-Pay",
                    "method": "UPI",
                    "notes": "Checked in at Billing Desk. Awaiting attending consultation.",
                    "charges": [
                        {"item": f"{department} — {visit}", "amount": balance},
                    ],
                }
                store["patients"].insert(0, patient)
                store["appointments"].append(
                    {
                        "slot": datetime.now().strftime("%H:%M"),
                        "patient_ref": ref,
                        "patient_name": name,
                        "doctor": attending,
                        "room": "Room 104",
                        "visit": visit,
                        "checkin": "Arrived",
                    }
                )
            self._send_json(201, copy.deepcopy(patient))
            return

        pay_match = _PAY_PATH_RE.match(unquote(path))
        if pay_match:
            ref = pay_match.group(1)
            body = self._read_json_body() or {}
            method = str(body.get("method") or "UPI").strip() or "UPI"
            with lock:
                target = next((p for p in store["patients"] if p["ref"] == ref), None)
                if target is None:
                    self._send_json(404, {"detail": "Patient not found"})
                    return
                target["status"] = "Paid"
                target["method"] = method
                updated = copy.deepcopy(target)
            self._send_json(200, updated)
            return

        self._send_json(404, {"detail": "Not found"})

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        # Keep stdout clean during live namespace demos.
        return


def create_portal_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
) -> ThreadingHTTPServer:
    """Create a threaded stdlib HTTP server for the MedCare EHR portal."""
    server = ThreadingHTTPServer((host, port), ClinicPortalHandler)
    server.portal_store = _create_initial_store()  # type: ignore[attr-defined]
    server.store_lock = threading.Lock()  # type: ignore[attr-defined]
    return server


def main() -> None:
    host = os.environ.get("HMG_PORTAL_HOST", DEFAULT_HOST)
    port = int(os.environ.get("HMG_PORTAL_PORT", str(DEFAULT_PORT)))
    server = create_portal_server(host=host, port=port)
    print(f"MedCare Multispecialty Clinic Portal listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
