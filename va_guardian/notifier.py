#!/usr/bin/env python3
"""
Optional Webhook Notification Dispatcher for VA-GUARDIAN v1.0.
Supports Telegram Bot API, Slack Incoming Webhooks, and Discord Webhooks.
Never blocks or fails report generation on network errors.
"""

from __future__ import annotations

import os
from typing import Any

import httpx


def get_webhook_config(override: dict[str, Any] | None = None) -> dict[str, Any]:
    ov = override or {}
    wtype = str(ov.get("type") or os.environ.get("VA_WEBHOOK_TYPE", "none")).strip().lower()
    if wtype in {"", "off", "disabled", "false", "0"}:
        wtype = "none"
    url = str(ov.get("url") or os.environ.get("VA_WEBHOOK_URL", "")).strip()
    tg_token = str(ov.get("telegram_token") or os.environ.get("VA_TELEGRAM_BOT_TOKEN", "")).strip()
    tg_chat = str(ov.get("telegram_chat_id") or os.environ.get("VA_TELEGRAM_CHAT_ID", "")).strip()

    configured = False
    if wtype == "telegram":
        configured = bool(tg_token and tg_chat)
    elif wtype in {"slack", "discord"}:
        configured = bool(url and url.startswith(("https://", "http://")))

    return {
        "type": wtype,
        "url": url,
        "telegram_token": tg_token,
        "telegram_chat_id": tg_chat,
        "configured": configured,
    }


def get_public_webhook_status() -> dict[str, Any]:
    cfg = get_webhook_config()
    return {
        "type": cfg["type"],
        "configured": cfg["configured"],
    }


def format_batch_alert(payload: dict[str, Any]) -> str:
    batch_id = payload.get("batch_id", "-")
    targets = payload.get("targets", [])
    lines = [
        f"🛡️ *VA-GUARDIAN v1.0 — Audit Selesai*",
        f"• Batch: `{batch_id}`",
        f"• Target: {len(targets)}",
    ]
    for t in targets[:5]:
        sevs: dict[str, int] = {}
        reg_cnt = 0
        for f in t.get("findings", []):
            s = f.get("severity", "INFO")
            sevs[s] = sevs.get(s, 0) + 1
            if f.get("is_regression"):
                reg_cnt += 1
        lines.append(
            f"  - *{t.get('target')}* | Skor: {t.get('posture_score', '-')}/100 ({t.get('posture_grade', '-')}) | "
            f"C:{sevs.get('CRITICAL', 0)} H:{sevs.get('HIGH', 0)} M:{sevs.get('MEDIUM', 0)}"
            + (f" | ⚠️ Regresi: {reg_cnt}" if reg_cnt else "")
        )
    return "\n".join(lines)


def send_webhook_message(text: str, override: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = get_webhook_config(override)
    if not cfg["configured"]:
        return {"sent": False, "type": cfg["type"], "message": "Webhook belum dikonfigurasi."}

    try:
        with httpx.Client(timeout=8.0) as client:
            if cfg["type"] == "telegram":
                api_url = f"https://api.telegram.org/bot{cfg['telegram_token']}/sendMessage"
                resp = client.post(
                    api_url,
                    json={"chat_id": cfg["telegram_chat_id"], "text": text, "parse_mode": "Markdown"},
                )
                resp.raise_for_status()
            elif cfg["type"] == "slack":
                resp = client.post(cfg["url"], json={"text": text})
                resp.raise_for_status()
            elif cfg["type"] == "discord":
                resp = client.post(cfg["url"], json={"content": text[:1900]})
                resp.raise_for_status()
        return {"sent": True, "type": cfg["type"], "message": f"Notifikasi terkirim via {cfg['type']}."}
    except Exception as exc:
        return {"sent": False, "type": cfg["type"], "message": f"Gagal kirim webhook: {exc}"}
