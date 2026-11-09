from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    "state_db": "data/state.db",
    "interval_minutes": 15,
    "first_run": "seed",          # seed = mark existing items as seen silently; send = alert everything
    "max_alerts_per_run": 40,     # beyond this, remaining alerts are bundled into a digest
    "filters": {
        "min_severity": "HIGH",   # CVE/advisory items at or above this are sent individually
        "low_severity_digest": True,  # below-threshold / unscored CVEs go into a compact digest
        "dedupe_cves": True,      # skip a CVE/advisory if every CVE in it was already alerted
        "watchlist": [],          # keywords that always trigger a full alert (vendor/product names)
        "watchlist_only": False,  # if true, CVE/advisory items must match the watchlist
        "exclude": [],            # keywords that suppress an item
        "news_keywords": [],      # news items must contain one of these (empty = send all news)
    },
    "site": {
        "title": "Vulnerability Watch",
        "description": "New CVEs, actively exploited vulnerabilities and security advisories, "
                       "collected from 40+ sources.",
        "base_url": "",           # e.g. https://<user>.github.io/<repo>  (or env SITE_BASE_URL)
        "retention_days": 365,    # items older than this drop off the site (they stay in the DB)
        "link_in_telegram": True, # add a "Blog →" link to Telegram alerts when base_url is known
    },
    "sources": [],
}


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def load_dotenv(path: str | Path = ".env") -> None:
    p = Path(path)
    if not p.is_file():
        return
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def load_config(path: str | Path) -> dict:
    with open(path) as f:
        cfg = _merge(DEFAULTS, yaml.safe_load(f) or {})
    tg = cfg.get("telegram") or {}
    chat = os.environ.get("TELEGRAM_CHAT_ID") or tg.get("chat_id") or ""
    if os.environ.get("SITE_BASE_URL"):
        cfg["site"]["base_url"] = os.environ["SITE_BASE_URL"].rstrip("/")
    cfg["secrets"] = {
        "telegram_token": os.environ.get("TELEGRAM_BOT_TOKEN") or tg.get("bot_token") or "",
        "telegram_chat_ids": [c.strip() for c in str(chat).split(",") if c.strip()],
        "telegram_thread_id": int(os.environ.get("TELEGRAM_THREAD_ID") or tg.get("thread_id") or 0) or None,
        "nvd_api_key": os.environ.get("NVD_API_KEY", ""),
        "github_token": os.environ.get("GITHUB_TOKEN", ""),
        "x_bearer_token": os.environ.get("X_BEARER_TOKEN", ""),
    }
    return cfg
