"""Core run loop: fetch every source, filter, dedupe, prioritise and deliver."""
from __future__ import annotations

import html
import json
import logging
import re
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from .models import SEVERITY_ORDER, Alert
from .sources import FETCHERS, RateLimited
from .site import page_url_for
from .store import Store
from .telegram import Telegram, format_alert, format_digest

log = logging.getLogger(__name__)

CVE_KINDS = ("cve", "advisory", "kev")
DEFAULT_LOOKBACK_H = {"nvd": 48, "github": 48, "cisa_kev": 24 * 7, "rss": 72, "x": 24}


def source_key(src: dict) -> str:
    t = src["type"]
    return f"{t}:{src['name']}" if t == "rss" else t


# Minimum minutes between polls of a source (overridable per source with `min_interval_minutes`).
#  nvd: NVD's best-practice guidance is to poll for updates no more than once every two hours.
#  x:   pay-per-use; hourly keeps costs predictable (plus max_reads_per_day).
DEFAULT_MIN_INTERVAL = {"nvd": 120, "x": 60, "cisa_kev": 0, "github": 0, "rss": 0}
SCHEDULE_SLACK = timedelta(minutes=3)    # cron runs drift; don't skip a source for being 30 s early
MAX_BACKOFF_MIN = 360                     # failing sources are retried at most every 6 h (< every lookback)
FAIL_NOTIFY_AT = 6                        # consecutive failures before a ⚠️ health message


@dataclass
class RunResult:
    fetched: int = 0
    sent: list[Alert] = field(default_factory=list)
    digest: list[Alert] = field(default_factory=list)
    dropped: int = 0
    seeded: int = 0
    skipped: list[str] = field(default_factory=list)       # not due yet / backing off
    not_modified: list[str] = field(default_factory=list)  # answered 304
    errors: dict[str, str] = field(default_factory=dict)
    health: list[str] = field(default_factory=list)        # messages about failing/recovered sources


def _ts(v: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(v) if v else None


def is_due(src: dict, st: dict, now: datetime) -> bool:
    nr = _ts(st.get("next_retry"))
    if nr and now < nr:
        return False
    minutes = src.get("min_interval_minutes", DEFAULT_MIN_INTERVAL.get(src["type"], 0))
    last_ok = _ts(st.get("last_ok"))
    return not (minutes and last_ok and now - last_ok < timedelta(minutes=minutes) - SCHEDULE_SLACK)


def fetch_all(sources: list[dict], secrets: dict, store: Store, res: RunResult,
              workers: int = 10) -> tuple[dict[str, list[Alert]], list[dict]]:
    """Fetch every due source in parallel. Returns ({source_key: alerts}, [updated source states]).
    States must be saved in the same transaction as the items (see run_once)."""
    now = datetime.now(timezone.utc)
    results: dict[str, list[Alert]] = {}
    states: list[dict] = []
    due: list[tuple[dict, dict]] = []
    for src in sources:
        if not src.get("enabled", True):
            continue
        st = store.get_source_state(source_key(src))
        if is_due(src, st, now):
            due.append((src, st))
        else:
            res.skipped.append(source_key(src))

    def run(src: dict, work: dict) -> list[Alert]:
        hours = src.get("lookback_hours", DEFAULT_LOOKBACK_H.get(src["type"], 48))
        return FETCHERS[src["type"]](src, timedelta(hours=hours), secrets, work)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {}
        for src, st in due:
            work = {"etag": st.get("etag"), "last_modified": st.get("last_modified"),
                    "cursor": json.loads(json.dumps(st.get("cursor") or {}))}
            futs[ex.submit(run, src, work)] = (src, st, work)
        for fut in as_completed(futs):
            src, st, work = futs[fut]
            key = source_key(src)
            st = dict(st, last_attempt=now.isoformat(timespec="seconds"), cursor=work["cursor"])
            try:
                alerts = fut.result()
            except Exception as e:  # one broken feed must never stop the others
                err = f"{type(e).__name__}: {str(e)[:200]}"
                res.errors[key] = err
                n = int(st.get("fail_count") or 0) + 1
                backoff = min(15 * 2 ** (n - 1), MAX_BACKOFF_MIN)
                if isinstance(e, RateLimited):
                    backoff = max(backoff, e.retry_after / 60)
                st.update(fail_count=n, last_error=err,
                          next_retry=(now + timedelta(minutes=backoff)).isoformat(timespec="seconds"))
                # keep the old etag/last_modified: a 200 we failed to parse must be re-fetched in full
                log.error("%s failed (%d in a row, next try in %.0f min): %s", key, n, backoff, err)
                if n == FAIL_NOTIFY_AT:
                    res.health.append(f"⚠️ <b>Source failing:</b> {key}\n{n} attempts in a row; last success "
                                      f"{st.get('last_ok') or 'never'}.\n<code>{html.escape(err)}</code>")
            else:
                if int(st.get("fail_count") or 0) >= FAIL_NOTIFY_AT:
                    res.health.append(f"✅ <b>Source recovered:</b> {key}")
                nm = work.pop("_not_modified", False)
                if nm:
                    res.not_modified.append(key)
                st.update(etag=work.get("etag"), last_modified=work.get("last_modified"),
                          last_ok=now.isoformat(timespec="seconds"), fail_count=0, next_retry=None,
                          last_error=None, last_items=len(alerts),
                          not_modified=int(st.get("not_modified") or 0) + (1 if nm else 0))
                results[key] = alerts
                log.info("%-32s %4d items%s", key, len(alerts), " (304 not modified)" if nm else "")
            states.append(st)
    return results, states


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
    store.ping()
    fetched, states = fetch_all(cfg["sources"], cfg["secrets"], store, res)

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

    # items from earlier runs whose delivery failed (their feed may now answer 304)
    queued = {a.uid for _, a in to_alert + to_digest}
    for key, a in store.pending_items():
        if a.uid in queued:
            continue
        verdict = classify(a, filters, store)
        if verdict == "drop":
            store.set_status(a.uid, "dropped")
            continue
        (to_alert if verdict == "alert" else to_digest).append((key, a))

    for st in states:
        store.save_source_state(st)  # same transaction as the items => no gaps on crash
    if dry_run:
        store.rollback()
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

    for msg in res.health:
        try:
            deliver(msg)
        except Exception:
            log.exception("could not deliver health message")

    site = cfg.get("site") or {}
    blog_base = site.get("base_url") if site.get("link_in_telegram", True) else ""
    for _, a in to_alert:
        finish([a], "alerted", deliver(format_alert(a, page_url_for(a, blog_base) if blog_base else None)))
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
