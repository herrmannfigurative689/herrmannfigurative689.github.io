from __future__ import annotations

import argparse
import os
import json
import logging
import signal
import sys
import time

from .config import load_config, load_dotenv
from .pipeline import run_once, source_key
from .store import Store
from .telegram import Telegram

log = logging.getLogger("vuln_alert")


def _not_configured(msg: str, args) -> int:
    """Scheduled GitHub runs before the secrets are added: warn and skip instead of failing
    (and emailing) every 15 minutes. Elsewhere it's an error."""
    if os.environ.get("GITHUB_ACTIONS") == "true" and args.once:
        print(f"::warning::vuln-alert not configured yet: {msg}. Add the repository secrets to start.")
        return 0
    print(msg, file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vuln-alert", description="Vulnerability alerts to Telegram")
    ap.add_argument("-c", "--config", default="config.yaml")
    ap.add_argument("--once", action="store_true", help="run a single scan and exit (for cron)")
    ap.add_argument("--dry-run", action="store_true", help="print alerts instead of sending; don't save state")
    ap.add_argument("--backfill", action="store_true", help="on first run, send everything in the lookback window instead of seeding")
    ap.add_argument("--test-telegram", action="store_true", help="send a test message and exit")
    ap.add_argument("--get-chat-id", action="store_true", help="print chat IDs that recently messaged the bot")
    ap.add_argument("--list-sources", action="store_true")
    ap.add_argument("--stats", action="store_true", help="show database statistics")
    ap.add_argument("--build-site", metavar="DIR", help="render the static blog into DIR and exit")
    ap.add_argument("--deploy-ftp", metavar="DIR", help="upload a built site DIR to the DEPLOY_FTP_* server and exit")
    ap.add_argument("--base-url", help="public URL of the site (default: site.base_url / SITE_BASE_URL)")
    ap.add_argument("--health", action="store_true", help="per-source polling status, failures and 304 counts")
    ap.add_argument("--recent", type=int, metavar="N", help="show the N most recently posted items")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    logging.getLogger("urllib3").setLevel(logging.WARNING)  # never log URLs containing the bot token

    load_dotenv()
    cfg = load_config(args.config)
    sec = cfg["secrets"]

    if args.list_sources:
        for s in cfg["sources"]:
            print(f"[{'x' if s.get('enabled', True) else ' '}] {source_key(s):35s} {s.get('url', '')}")
        return 0

    if args.build_site:
        from .site import build_site
        store = Store.from_env(cfg["state_db"])
        try:
            res = build_site(store, args.build_site, base_url=args.base_url or cfg["site"].get("base_url", ""),
                             site_cfg=cfg["site"], record=not args.dry_run)
        finally:
            store.close()
        print(json.dumps(res))
        return 0

    if args.deploy_ftp:
        from .deploy import deploy
        print(json.dumps(deploy(args.deploy_ftp, dry_run=args.dry_run)))
        return 0

    if args.health:
        store = Store.from_env(cfg["state_db"])
        print(f"{'source':34s} {'last ok':20s} {'fails':5s} {'304s':5s} next retry / last error")
        for r in store.source_health():
            extra = f"{r['next_retry'] or ''} {r['last_error'] or ''}".strip()
            print(f"{r['source_key'][:34]:34s} {(r['last_ok'] or 'never')[:19]:20s} {r['fail_count']:<5d} "
                  f"{r['not_modified']:<5d} {extra[:80]}")
        return 0

    if args.stats or args.recent:
        store = Store.from_env(cfg["state_db"])
        if args.stats:
            st = store.stats()
            print(f"items stored : {st['items_total']}")
            print(f"  by status  : {st['by_status']}")
            print(f"  by kind    : {st['by_kind']}")
            print(f"posts        : {st['posts_total']} (last 24h: {st['posts_24h']})")
            for row in st["top_sources_posted"]:
                print(f"  {row[0]:28s} {row[1]}")
        if args.recent:
            for r in store.recent_posted(args.recent):
                print(f"{r['posted_at']}  {r['mode']:6s} {(r['severity'] or r['kind']):9s} {r['source'][:18]:18s} {r['title'][:80]}")
        return 0

    tg = None
    if not args.dry_run or args.test_telegram or args.get_chat_id:
        if not sec["telegram_token"]:
            return _not_configured("TELEGRAM_BOT_TOKEN is not set (see README)", args)
        tg = Telegram(sec["telegram_token"], sec["telegram_chat_ids"], thread_id=sec["telegram_thread_id"])

    if args.get_chat_id:
        me = tg._call("getMe", {}).get("result", {})
        print(f"Bot: @{me.get('username')} ({me.get('first_name')})")
        hook = tg._call("getWebhookInfo", {}).get("result", {})
        if hook.get("url"):
            print("This bot has a webhook set, so Telegram won't return updates here. Remove it with "
                  "https://api.telegram.org/bot<TOKEN>/deleteWebhook and try again.")
            return 1
        chats: dict = {}
        for u in tg.get_updates():
            for key in ("message", "channel_post", "edited_channel_post", "my_chat_member", "chat_member"):
                chat = (u.get(key) or {}).get("chat") or {}
                if chat.get("id") is not None:
                    chats[chat["id"]] = chat
        if not chats:
            print("No chats found. Make the bot an admin of the channel (or add it to the group), post a "
                  "new message there, then run this again. Telegram keeps updates for 24 hours.")
            return 1
        print("chat_id\ttype\ttitle")
        for cid, c in chats.items():
            print(f"{cid}\t{c.get('type')}\t{c.get('title') or c.get('username') or c.get('first_name') or ''}")
        return 0

    if tg and not sec["telegram_chat_ids"]:
        return _not_configured("TELEGRAM_CHAT_ID is not set (use --get-chat-id)", args)

    if args.test_telegram:
        tg.send("✅ <b>vuln-alert</b> is connected. You will receive vulnerability alerts here.")
        print("sent")
        return 0

    store = Store.from_env(cfg["state_db"])
    try:
        return _loop(args, cfg, store, tg)
    finally:
        store.close()


def _loop(args, cfg, store, tg) -> int:
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))

    first = True
    while True:
        started = time.monotonic()
        try:
            res = run_once(cfg, store, None if args.dry_run else tg, dry_run=args.dry_run,
                           force_send=args.backfill and first)
            log.info("run done: fetched=%d alerts=%d digest=%d dropped=%d seeded=%d not-modified=%d "
                     "skipped=%d errors=%d", res.fetched, len(res.sent), len(res.digest), res.dropped,
                     res.seeded, len(res.not_modified), len(res.skipped), len(res.errors))
            if res.seeded and tg and not args.dry_run:
                enabled = sum(1 for s in cfg["sources"] if s.get("enabled", True))
                tg.send(f"🛰 <b>vuln-alert started</b>\nMonitoring {enabled} sources. "
                        f"Indexed {res.seeded} existing items; you'll be alerted on anything new.")
            store.prune(int(cfg.get("prune_filtered_days", 0)))
        except KeyboardInterrupt:
            return 130
        except Exception:
            log.exception("run failed")
            if args.once:
                return 1
        first = False
        if args.once or stop["flag"]:
            return 0
        sleep_for = max(30, cfg["interval_minutes"] * 60 - (time.monotonic() - started))
        log.info("sleeping %.0fs", sleep_for)
        try:
            for _ in range(int(sleep_for)):
                if stop["flag"]:
                    return 0
                time.sleep(1)
        except KeyboardInterrupt:
            return 130
