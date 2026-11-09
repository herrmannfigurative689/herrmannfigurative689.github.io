"""Telegram Bot API sender with formatting, chunking and rate-limit handling."""
from __future__ import annotations

import html
import logging
import time

import requests

from .models import Alert

log = logging.getLogger(__name__)
MAX_LEN = 4096

ICONS = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "NONE": "⚪"}
KIND_ICONS = {"kev": "🚨", "news": "📰", "advisory": "🛡", "cve": "🐞", "exploit": "💣", "vendor": "🏢", "social": "🐦"}


def esc(s: str) -> str:
    return html.escape(s or "", quote=False)


def format_alert(a: Alert, blog_url: str | None = None) -> str:
    icon = KIND_ICONS.get(a.kind, "🔔") if a.kind in ("kev", "exploit", "social") else ICONS.get(a.severity or "", KIND_ICONS.get(a.kind, "🔔"))
    head = f"{icon} <b>{esc(a.title)}</b>"
    meta = [f"<i>{esc(a.source)}</i>"]
    if a.severity and a.kind not in ("news", "social"):
        meta.append(f"{a.severity}{f' {a.score:.1f}' if a.score is not None else ''}")
    if a.published:
        meta.append(a.published.strftime("%Y-%m-%d %H:%M UTC") if a.published.utcoffset() is not None
                    else a.published.strftime("%Y-%m-%d"))
    lines = [head, " · ".join(meta)]
    if a.tags:
        lines.append(" ".join(f"#{esc(t.replace(' ', '_'))}" for t in a.tags))
    if a.products:
        lines.append("📦 " + esc(", ".join(a.products)))
    if a.cves and a.kind not in ("cve",):
        lines.append("🔖 " + esc(", ".join(a.cves[:8])))
    if a.matched_keywords:
        lines.append("🎯 Watchlist: " + esc(", ".join(a.matched_keywords)))
    if a.summary:
        lines.append("")
        lines.append(esc(a.summary))
    links = []
    if a.url.startswith(("http://", "https://")):
        links.append(f'<a href="{html.escape(a.url, quote=True)}">Details →</a>')
    if blog_url:
        links.append(f'<a href="{html.escape(blog_url, quote=True)}">Blog →</a>')
    if links:
        lines.append("\n" + "  ·  ".join(links))
    msg = "\n".join(lines)
    if len(msg) > MAX_LEN:
        msg = msg[: MAX_LEN - 20] + "…"
    return msg


def format_digest(alerts: list[Alert], title: str, with_items: bool = False):
    """Compact list for overflow/low-severity alerts, split into <=4096-char messages.
    with_items=True returns [(text, [alerts in that message]), ...]."""
    chunks: list[tuple[str, list[Alert]]] = []
    cur, cur_items = f"<b>{esc(title)}</b>\n", []
    for a in alerts:
        sev = ICONS.get(a.severity or "", KIND_ICONS.get(a.kind, "•"))
        line = f'{sev} <a href="{html.escape(a.url, quote=True)}">{esc(a.title[:150])}</a> <i>({esc(a.source)})</i>\n'
        if len(cur) + len(line) > MAX_LEN - 50 and cur_items:
            chunks.append((cur, cur_items))
            cur, cur_items = "", []
        cur += line
        cur_items.append(a)
    if cur_items:
        chunks.append((cur, cur_items))
    return chunks if with_items else [c for c, _ in chunks]


class Telegram:
    # Telegram Bot FAQ: <= 1 message/second to a single chat, <= 20 messages/minute to a group
    # (channels/groups have negative ids or @usernames), ~30 messages/second overall.
    PRIVATE_INTERVAL = 1.05
    GROUP_INTERVAL = 3.1

    def __init__(self, token: str, chat_ids: list[str], *, thread_id: int | None = None,
                 private_interval: float | None = None, group_interval: float | None = None):
        self.base = f"https://api.telegram.org/bot{token}"
        self.chat_ids = chat_ids
        self.thread_id = thread_id
        self.private_interval = self.PRIVATE_INTERVAL if private_interval is None else private_interval
        self.group_interval = self.GROUP_INTERVAL if group_interval is None else group_interval
        self._last: dict[str, float] = {}
        self.s = requests.Session()

    def _interval(self, chat: str) -> float:
        return self.group_interval if str(chat).startswith(("-", "@")) else self.private_interval

    def _call(self, method: str, payload: dict, attempts: int = 5) -> dict:
        chat = str(payload.get("chat_id", ""))
        for i in range(attempts):
            if chat:
                wait = self._interval(chat) - (time.monotonic() - self._last.get(chat, 0.0))
                if wait > 0:
                    time.sleep(wait)
            try:
                r = self.s.post(f"{self.base}/{method}", json=payload, timeout=30)
                if chat:
                    self._last[chat] = time.monotonic()
                data = r.json()
            except (requests.RequestException, ValueError) as e:
                log.warning("Telegram %s failed (%s), retry %d", method, type(e).__name__, i + 1)
                time.sleep(2 ** i)
                continue
            if data.get("ok"):
                return data
            if r.status_code == 429:
                retry = int((data.get("parameters") or {}).get("retry_after", 5))
                log.warning("Telegram rate limited, sleeping %ss", retry)
                time.sleep(retry + 1)
                continue
            if r.status_code >= 500:
                time.sleep(2 ** i)
                continue
            raise RuntimeError(f"Telegram {method} error {r.status_code}: {data.get('description')}")
        raise RuntimeError(f"Telegram {method}: giving up after {attempts} attempts")

    def send(self, text: str) -> list[tuple[str, int | None]]:
        """Send to every configured chat. Returns [(chat_id, message_id), ...]."""
        out = []
        for chat in self.chat_ids:
            payload = {"chat_id": chat, "text": text, "parse_mode": "HTML",
                       "disable_web_page_preview": True}
            if self.thread_id:
                payload["message_thread_id"] = self.thread_id
            res = self._call("sendMessage", payload)
            out.append((str(chat), (res.get("result") or {}).get("message_id")))
        return out

    def get_updates(self) -> list[dict]:
        return self._call("getUpdates", {}).get("result", [])
