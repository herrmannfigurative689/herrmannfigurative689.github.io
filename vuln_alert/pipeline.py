"""Core run loop: fetch every source, filter, dedupe, prioritise and deliver."""
from __future__ import annotations

import logging
import re
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from .models import SEVERITY_ORDER, Alert
from .sources import FETCHERS
from .store import Store
from .telegram import Telegram, format_alert, format_digest

log = logging.getLogger(__name__)

CVE_KINDS = ("cve", "advisory", "kev")
DEFAULT_LOOKBACK_H = {"nvd": 48, "github": 48, "cisa_kev": 24 * 7, "rss": 72, "x": 24}


def source_key(src: dict) -> str:
    t = src["type"]
    return f"{t}:{src['name']}" if t == "rss" else t


@dataclass
class RunResult:
    fetched: int = 0
    sent: list[Alert] = field(default_factory=list)
    digest: list[Alert] = field(default_factory=list)
    dropped: int = 0
    seeded: int = 0
    errors: dict[str, str] = field(default_factory=dict)


def fetch_all(sources: list[dict], secrets: dict, workers: int = 10) -> tuple[dict[str, list[Alert]], dict[str, str]]:
    results: dict[str, list[Alert]] = {}
    errors: dict[str, str] = {}
    enabled = [s for s in sources if s.get("enabled", True)]

    def run(src: dict) -> list[Alert]:
        hours = src.get("lookback_hours", DEFAULT_LOOKBACK_H.get(src["type"], 48))
        return FETCHERS[src["type"]](src, timedelta(hours=hours), secrets)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(run, s): s for s in enabled}
        for fut in as_completed(futs):
            key = source_key(futs[fut])
            try:
                results[key] = fut.result()
                log.info("%-32s %4d items", key, len(results[key]))
            except Exception as e:  # one broken feed must never stop the others
                errors[key] = f"{type(e).__name__}: {str(e)[:200]}"
                log.error("%s failed: %s", key, errors[key])
    return results, errors


@lru_cache(maxsize=512)
def _kw_regex(word: str) -> re.Pattern:
    """Keywords match at a word start ("vulnerab" -> "vulnerability", "patch" -> "patches" but not
    "dispatch"). Short keywords (<=4 chars, e.g. "rce", "poc", "bug") must be whole words (+plural)."""
    w = re.escape(word.lower().strip())
    tail = r"(?:s|es)?\b" if len(word.strip()) <= 4 else ""
    return re.compile(rf"(?<![a-z0-9]){w}{tail}")


def _kw_match(text: str, words: list[str]) -> list[str]:
    return [w for w in words if w.strip() and _kw_regex(w).search(text)]


def classify(a: Alert, filters: dict, store: Optional[Store]) -> str:
    """Return 'alert', 'digest' or 'drop'."""
    text = a.text_blob()
    if _kw_match(text, filters.get("exclude") or []):
        return "drop"
    a.matched_keywords = _kw_match(text, filters.get("watchlist") or [])

    if a.kind == "kev":
        return "alert"  # actively exploited — always
    if a.kind in ("news", "vendor", "exploit", "social"):
        if a.kind == "news" and filters.get("news_keywords") and not a.matched_keywords:
            if not _kw_match(text, filters["news_keywords"]) and not a.cves:
                return "drop"
        return "alert"

    # cve / advisory
    if filters.get("dedupe_cves") and store and a.cves and all(store.cve_alerted(c) for c in a.cves):
        return "drop"
    if a.matched_keywords:
        return "alert"
    if filters.get("watchlist_only") and filters.get("watchlist"):
        return "drop"
    threshold = SEVERITY_ORDER.get(str(filters.get("min_severity", "HIGH")).upper(), 3)
    if a.severity_rank >= threshold:
        return "alert"
    return "digest" if filters.get("low_severity_digest", True) else "drop"


def priority(a: Alert) -> tuple:
    kind_rank = {"kev": 5, "exploit": 4}.get(a.kind, 0)
    ts = a.published or datetime.min.replace(tzinfo=timezone.utc)
    return (bool(a.matched_keywords), kind_rank, a.severity_rank, a.score or 0, ts)


def run_once(cfg: dict, store: Store, tg: Optional[Telegram], *, dry_run: bool = False,
             force_send: bool = False) -> RunResult:
    """One full scan. Every fetched item is written to the `items` table with its outcome;
    every delivered Telegram message is written to `posts`. In dry-run nothing is committed."""
    res = RunResult()
    filters = cfg["filters"]
    fetched, res.errors = fetch_all(cfg["sources"], cfg["secrets"])

    to_alert: list[tuple[str, Alert]] = []
    to_digest: list[tuple[str, Alert]] = []
    batch_cves: set[str] = set()
    for key, alerts in fetched.items():
        res.fetched += len(alerts)
        seeding = cfg["first_run"] == "seed" and not force_send and not store.source_known(key)
        for a in alerts:
            if store.is_seen(a.uid):
                continue
            if seeding:
                store.save_item(a, key, "seeded")
                if a.kind in CVE_KINDS:
                    store.mark_cves(a.cves)
                res.seeded += 1
                continue
            # cross-source dedupe within this run (e.g. NVD + GHSA for the same CVE)
            if a.kind in ("cve", "advisory") and filters.get("dedupe_cves") and a.cves and set(a.cves) <= batch_cves:
                verdict = "drop"
            else:
                verdict = classify(a, filters, store)
            if verdict == "drop":
                store.save_item(a, key, "dropped")
                res.dropped += 1
                continue
            if a.kind in CVE_KINDS:
                batch_cves.update(a.cves)
            store.save_item(a, key, "pending")  # kept even if delivery fails; retried next run
            (to_alert if verdict == "alert" else to_digest).append((key, a))
    if dry_run:
        store.db.rollback()
    else:
        store.commit()

    to_alert.sort(key=lambda x: priority(x[1]), reverse=True)
    limit = int(cfg.get("max_alerts_per_run", 40))
    overflow, to_alert = to_alert[limit:], to_alert[:limit]
    to_digest = overflow + sorted(to_digest, key=lambda x: priority(x[1]), reverse=True)

    def deliver(text: str) -> list[tuple[str, Optional[int]]]:
        if dry_run or tg is None:
            print(text, "\n" + "-" * 60)
            return []
        return tg.send(text)

    def finish(items: list[Alert], status: str, deliveries) -> None:
        if dry_run:
            return
        store.record_posts([a.uid for a in items], "telegram", "alert" if status == "alerted" else "digest", deliveries)
        for a in items:
            store.set_status(a.uid, status)
            if a.kind in CVE_KINDS:
                store.mark_cves(a.cves)
        store.commit()

    for _, a in to_alert:
        finish([a], "alerted", deliver(format_alert(a)))
        res.sent.append(a)

    if to_digest:
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        items = [a for _, a in to_digest]
        # chunk-by-chunk so that a mid-digest failure only retries the unsent part
        chunks = format_digest(items, f"📋 Digest — {len(items)} more items ({stamp})", with_items=True)
        for text, chunk_items in chunks:
            finish(chunk_items, "digest", deliver(text))
            res.digest.extend(chunk_items)
    return res
