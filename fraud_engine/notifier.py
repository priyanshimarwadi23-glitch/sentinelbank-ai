"""Outbound SMTP Email and Webhook alert dispatcher with safe non-blocking delivery."""

from __future__ import annotations

import json
import smtplib
import threading
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any

DEFAULT_ALERT_CHANNELS: dict[str, Any] = {
    "smtp_enabled": False,
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "alerts@sentinelbank.in",
    "webhook_enabled": False,
    "webhook_url": "",
}


def normalize_alert_channels(
    raw: dict[str, Any] | None = None, existing: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Normalize alert channel config while preserving existing password if omitted/masked."""
    base = dict(DEFAULT_ALERT_CHANNELS)
    if existing:
        base.update(existing)
    if not raw:
        return base

    for key in ("smtp_enabled", "webhook_enabled"):
        if key in raw:
            base[key] = bool(raw[key])
    for key in ("smtp_host", "smtp_user", "smtp_from", "webhook_url"):
        if key in raw:
            base[key] = str(raw[key]).strip()
    if "smtp_port" in raw:
        try:
            base["smtp_port"] = max(1, min(65535, int(raw["smtp_port"])))
        except (TypeError, ValueError):
            base["smtp_port"] = 587
    if "smtp_password" in raw:
        pw = str(raw["smtp_password"])
        if pw and pw != "********":
            base["smtp_password"] = pw
    return base


def public_alert_channels(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return UI-safe channel configuration with masked SMTP password."""
    clean = dict(cfg)
    clean["has_smtp_password"] = bool(clean.get("smtp_password"))
    clean["smtp_password"] = "********" if clean.get("smtp_password") else ""
    return clean


def send_webhook_sync(url: str, payload: dict[str, Any], timeout: float = 3.0) -> tuple[bool, str]:
    """Send a JSON alert payload to a Slack/Discord/custom webhook endpoint."""
    if not url or not (url.startswith("http://") or url.startswith("https://")):
        return False, "Invalid webhook URL (must start with http:// or https://)."
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "SentinelBank-AI/2.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300, f"HTTP {resp.status}"
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return False, str(exc)


def send_smtp_sync(
    cfg: dict[str, Any], to_email: str, subject: str, body: str, timeout: float = 4.0
) -> tuple[bool, str]:
    """Send an alert email via SMTP with STARTTLS or SSL."""
    host = str(cfg.get("smtp_host", "")).strip()
    if not host or not to_email:
        return False, "SMTP host or recipient email missing."
    port = int(cfg.get("smtp_port", 587))
    user = str(cfg.get("smtp_user", "")).strip()
    pw = str(cfg.get("smtp_password", ""))
    sender = str(cfg.get("smtp_from", "alerts@sentinelbank.in")).strip() or "alerts@sentinelbank.in"

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)

    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=timeout) as server:
                if user and pw:
                    server.login(user, pw)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as server:
                server.ehlo()
                try:
                    server.starttls()
                except smtplib.SMTPException:
                    pass
                if user and pw:
                    server.login(user, pw)
                server.send_message(msg)
        return True, "Email sent"
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        return False, str(exc)


def dispatch_alert_async(
    cfg: dict[str, Any],
    *,
    event_type: str,
    title: str,
    message: str,
    recipient_email: str = "",
    metadata: dict[str, Any] | None = None,
) -> None:
    """Dispatch configured SMTP/Webhook alerts in a background daemon thread."""
    if not cfg.get("webhook_enabled") and not cfg.get("smtp_enabled"):
        return

    def _worker() -> None:
        if cfg.get("webhook_enabled") and cfg.get("webhook_url"):
            send_webhook_sync(
                str(cfg["webhook_url"]),
                {
                    "service": "SentinelBank AI",
                    "event": event_type,
                    "title": title,
                    "message": message,
                    "recipient_email": recipient_email,
                    **(metadata or {}),
                },
            )
        if cfg.get("smtp_enabled") and recipient_email and cfg.get("smtp_host"):
            send_smtp_sync(cfg, recipient_email, f"[SentinelBank AI] {title}", message)

    threading.Thread(target=_worker, daemon=True).start()
