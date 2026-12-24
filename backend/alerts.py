"""Optional non-blocking webhook and Telegram alerting for HMG 3.0."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

import httpx

from backend.models import utc_now_iso

logger = logging.getLogger("hmg.alerts")

ALERT_TIERS = frozenset({"medium", "high"})
DEFAULT_ALERT_TIMEOUT = 3.0
_BACKGROUND_TASKS: set[asyncio.Task[Any]] = set()


def get_alerts_configured() -> dict[str, bool]:
    """Return boolean-only alert channel status without exposing secrets or URLs."""
    webhook_url = os.environ.get("HMG_WEBHOOK_URL", "").strip()
    tg_token = os.environ.get("HMG_TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat_id = os.environ.get("HMG_TELEGRAM_CHAT_ID", "").strip()
    return {
        "webhook": bool(webhook_url),
        "telegram": bool(tg_token and tg_chat_id),
    }


def _build_alert_text(incident: dict[str, Any]) -> str:
    tier = str(incident.get("risk_tier", "unknown")).upper()
    inc_id = incident.get("id", "?")
    score = incident.get("risk_score", 0)
    summary = incident.get("owner_summary") or incident.get("reason") or ""
    return f"[HMG 3.0] {tier} Alert (INC-{inc_id}, score {score}/100): {summary}".strip()


async def send_incident_alert(
    incident: dict[str, Any],
    timeout: float = DEFAULT_ALERT_TIMEOUT,
) -> dict[str, bool]:
    """Send notification-only alerts for medium/high incidents without raising."""
    results = {"webhook": False, "telegram": False}
    risk_tier = str(incident.get("risk_tier", "")).lower()
    if risk_tier not in ALERT_TIERS:
        return results

    webhook_url = os.environ.get("HMG_WEBHOOK_URL", "").strip()
    tg_token = os.environ.get("HMG_TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat_id = os.environ.get("HMG_TELEGRAM_CHAT_ID", "").strip()
    if not webhook_url and not (tg_token and tg_chat_id):
        return results

    text = _build_alert_text(incident)
    payload = {
        "event": "hmg_incident_alert",
        "incident_id": incident.get("id"),
        "source_ip": incident.get("source_ip"),
        "friendly_name": incident.get("friendly_name"),
        "risk_score": incident.get("risk_score"),
        "risk_tier": risk_tier,
        "status": incident.get("status"),
        "text": text,
        "summary": incident.get("owner_summary") or incident.get("reason") or "",
        "timestamp": utc_now_iso(),
    }

    async with httpx.AsyncClient(timeout=timeout) as client:
        if webhook_url:
            try:
                resp = await client.post(webhook_url, json=payload)
                results["webhook"] = resp.status_code < 400
                if not results["webhook"]:
                    logger.warning("Alert webhook returned HTTP %s", resp.status_code)
            except Exception as exc:
                logger.warning("Alert webhook delivery failed: %s", exc)

        if tg_token and tg_chat_id:
            tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
            try:
                resp = await client.post(
                    tg_url,
                    json={"chat_id": tg_chat_id, "text": text},
                )
                results["telegram"] = resp.status_code < 400
                if not results["telegram"]:
                    logger.warning("Telegram alert returned HTTP %s", resp.status_code)
            except Exception as exc:
                logger.warning("Telegram alert delivery failed: %s", exc)

    return results


def schedule_incident_alert(incident: dict[str, Any]) -> asyncio.Task[dict[str, bool]] | None:
    """Schedule a non-blocking alert task for medium/high incidents if configured."""
    if str(incident.get("risk_tier", "")).lower() not in ALERT_TIERS:
        return None
    configured = get_alerts_configured()
    if not configured["webhook"] and not configured["telegram"]:
        return None
    try:
        task = asyncio.create_task(send_incident_alert(incident))
        _BACKGROUND_TASKS.add(task)
        task.add_done_callback(_BACKGROUND_TASKS.discard)
        return task
    except RuntimeError:
        return None
