"""Optional completion notifications."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from .execution import console


def post_json(
    url: str,
    payload: dict,
    timeout: int = 10,
) -> tuple[bool, str]:
    """POST a small JSON payload and return success plus diagnostic detail."""

    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "recon-automation/2",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(
            request,
            timeout=timeout,
        ) as response:
            return 200 <= response.status < 300, f"HTTP {response.status}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, str(exc)


def send_alerts(
    message: str,
    slack_webhook: str | None,
    telegram_token: str | None,
    telegram_chat_id: str | None,
) -> None:
    """Send configured Slack and Telegram completion notifications."""

    if slack_webhook:
        ok, detail = post_json(slack_webhook, {"text": message})
        console(f"[{'+' if ok else '!'}] Slack alert: {detail}")

    if telegram_token and telegram_chat_id:
        url = (
            f"https://api.telegram.org/bot{telegram_token}/sendMessage"
        )
        ok, detail = post_json(
            url,
            {
                "chat_id": telegram_chat_id,
                "text": message,
                "disable_web_page_preview": True,
            },
        )
        console(f"[{'+' if ok else '!'}] Telegram alert: {detail}")
