"""SQLite database: every item ever fetched (news, CVEs, advisories) and every post made.

Tables
  items  – one row per unique item (uid). `status` tells what happened to it:
             pending  – selected for posting, not yet delivered (retried next run)
             alerted  – posted as a full alert
             digest   – posted inside a digest message
             dropped  – filtered out (keywords / severity / duplicate CVE)
             seeded   – existed when the source was first added (not posted)
  posts  – one row per delivered message per item: channel (telegram, later: blog, ...),
           target (chat id), message_id returned by Telegram, mode (alert|digest), time.
  cves   – CVE IDs already alerted, for cross-source de-duplication.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Optional

from .models import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    uid         TEXT PRIMARY KEY,
    source_key  TEXT NOT NULL,
    source      TEXT NOT NULL,
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL,
    url         TEXT,
    summary     TEXT,
    severity    TEXT,
    score       REAL,
    cves        TEXT,           -- JSON list
    products    TEXT,           -- JSON list
    tags        TEXT,           -- JSON list
    matched     TEXT,           -- JSON list of watchlist hits
    published   TEXT,           -- ISO-8601 UTC
    first_seen  TEXT NOT NULL,  -- ISO-8601 UTC
    status      TEXT NOT NULL,
    status_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS items_source   ON items(source_key);
CREATE INDEX IF NOT EXISTS items_status   ON items(status);
CREATE INDEX IF NOT EXISTS items_pub      ON items(published);
CREATE INDEX IF NOT EXISTS items_kind     ON items(kind);

CREATE TABLE IF NOT EXISTS posts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    uid         TEXT NOT NULL REFERENCES items(uid),
    channel     TEXT NOT NULL,   -- 'telegram'
    target      TEXT,            -- chat id
    message_id  INTEGER,
    mode        TEXT NOT NULL,   -- 'alert' | 'digest'
    posted_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS posts_uid ON posts(uid);
CREATE INDEX IF NOT EXISTS posts_channel ON posts(channel, posted_at);

CREATE TABLE IF NOT EXISTS cves (cve TEXT PRIMARY KEY, first_alerted TEXT NOT NULL);

-- per-source polling state: HTTP validators, cursors, schedule and failure backoff
CREATE TABLE IF NOT EXISTS source_state (
    source_key    TEXT PRIMARY KEY,
    last_attempt  TEXT,
    last_ok       TEXT,
    etag          TEXT,
    last_modified TEXT,
    cursor        TEXT,          -- JSON (e.g. X since_id + daily read counter)
    fail_count    INTEGER NOT NULL DEFAULT 0,
    next_retry    TEXT,
    last_error    TEXT,
    last_items    INTEGER,
    not_modified  INTEGER NOT NULL DEFAULT 0   -- count of 304 responses (bandwidth saved)
);
"""

DONE_STATUSES = ("alerted", "digest", "dropped", "seeded")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str | Path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    # ---- items -------------------------------------------------------------
    def is_seen(self, uid: str) -> bool:
        """True if the item was already handled (pending items are retried)."""
        row = self.db.execute("SELECT status FROM items WHERE uid=?", (uid,)).fetchone()
        return row is not None and row["status"] in DONE_STATUSES

    def source_known(self, source_key: str) -> bool:
        return self.db.execute("SELECT 1 FROM items WHERE source_key=? LIMIT 1", (source_key,)).fetchone() is not None

    def save_item(self, a: Alert, source_key: str, status: str) -> None:
        now = _now()
        self.db.execute("""
            INSERT INTO items (uid, source_key, source, kind, title, url, summary, severity, score,
                               cves, products, tags, matched, published, first_seen, status, status_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(uid) DO UPDATE SET
                title=excluded.title, url=excluded.url, summary=excluded.summary,
                severity=excluded.severity, score=excluded.score, cves=excluded.cves,
                products=excluded.products, tags=excluded.tags, matched=excluded.matched,
                published=excluded.published, status=excluded.status,
                status_at=excluded.status_at
        """, (a.uid, source_key, a.source, a.kind, a.title, a.url, a.summary, a.severity, a.score,
              json.dumps(a.cves), json.dumps(a.products), json.dumps(a.tags), json.dumps(a.matched_keywords),
              _iso(a.published), now, status, now))

    def set_status(self, uid: str, status: str) -> None:
        self.db.execute("UPDATE items SET status=?, status_at=? WHERE uid=?", (status, _now(), uid))

    def pending_items(self) -> list[tuple[str, Alert]]:
        """Items selected for posting whose delivery hasn't succeeded yet."""
        out = []
        for r in self.db.execute("SELECT * FROM items WHERE status='pending' ORDER BY first_seen"):
            pub = datetime.fromisoformat(r["published"]) if r["published"] else None
            out.append((r["source_key"], Alert(
                uid=r["uid"], source=r["source"], kind=r["kind"], title=r["title"], url=r["url"] or "",
                summary=r["summary"] or "", published=pub, score=r["score"], severity=r["severity"],
                cves=json.loads(r["cves"] or "[]"), products=json.loads(r["products"] or "[]"),
                tags=json.loads(r["tags"] or "[]"), matched_keywords=json.loads(r["matched"] or "[]"))))
        return out

    # ---- source polling state ------------------------------------------------
    def get_source_state(self, key: str) -> dict:
        r = self.db.execute("SELECT * FROM source_state WHERE source_key=?", (key,)).fetchone()
        if not r:
            return {"source_key": key, "fail_count": 0, "not_modified": 0, "cursor": {}}
        d = dict(r)
        d["cursor"] = json.loads(d["cursor"] or "{}")
        return d

    def save_source_state(self, st: dict) -> None:
        self.db.execute("""
            INSERT INTO source_state (source_key, last_attempt, last_ok, etag, last_modified, cursor,
                                      fail_count, next_retry, last_error, last_items, not_modified)
            VALUES (:source_key, :last_attempt, :last_ok, :etag, :last_modified, :cursor,
                    :fail_count, :next_retry, :last_error, :last_items, :not_modified)
            ON CONFLICT(source_key) DO UPDATE SET
                last_attempt=excluded.last_attempt, last_ok=excluded.last_ok, etag=excluded.etag,
                last_modified=excluded.last_modified, cursor=excluded.cursor,
                fail_count=excluded.fail_count, next_retry=excluded.next_retry,
                last_error=excluded.last_error, last_items=excluded.last_items,
                not_modified=excluded.not_modified""",
            {k: st.get(k) for k in ("source_key", "last_attempt", "last_ok", "etag", "last_modified",
                                    "fail_count", "next_retry", "last_error", "last_items", "not_modified")}
            | {"cursor": json.dumps(st.get("cursor") or {})})

    def source_health(self) -> list[sqlite3.Row]:
        return self.db.execute("""SELECT source_key, last_ok, fail_count, next_retry, last_error, not_modified
                                  FROM source_state ORDER BY fail_count DESC, source_key""").fetchall()

    # ---- posts -------------------------------------------------------------
    def record_posts(self, uids: Iterable[str], channel: str, mode: str,
                     deliveries: list[tuple[str, Optional[int]]]) -> None:
        """deliveries = [(target, message_id), ...] returned by the sender."""
        now = _now()
        rows = [(uid, channel, target, mid, mode, now) for uid in uids for target, mid in deliveries]
        self.db.executemany(
            "INSERT INTO posts (uid, channel, target, message_id, mode, posted_at) VALUES (?,?,?,?,?,?)", rows)

    def was_posted(self, uid: str, channel: str = "telegram") -> bool:
        return self.db.execute("SELECT 1 FROM posts WHERE uid=? AND channel=? LIMIT 1",
                               (uid, channel)).fetchone() is not None

    # ---- CVE de-dup --------------------------------------------------------
    def cve_alerted(self, cve: str) -> bool:
        return self.db.execute("SELECT 1 FROM cves WHERE cve=?", (cve,)).fetchone() is not None

    def mark_cves(self, cves: list[str]) -> None:
        now = _now()
        self.db.executemany("INSERT OR IGNORE INTO cves VALUES (?,?)", [(c, now) for c in cves])

    # ---- queries / maintenance ----------------------------------------------
    def stats(self) -> dict:
        q = self.db.execute
        return {
            "items_total": q("SELECT count(*) FROM items").fetchone()[0],
            "by_status": dict(q("SELECT status, count(*) FROM items GROUP BY status").fetchall()),
            "by_kind": dict(q("SELECT kind, count(*) FROM items GROUP BY kind").fetchall()),
            "posts_total": q("SELECT count(*) FROM posts").fetchone()[0],
            "posts_24h": q("SELECT count(*) FROM posts WHERE posted_at >= ?",
                           ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),)).fetchone()[0],
            "top_sources_posted": q("""SELECT i.source, count(DISTINCT p.uid) n FROM posts p
                                        JOIN items i ON i.uid=p.uid GROUP BY i.source
                                        ORDER BY n DESC LIMIT 10""").fetchall(),
        }

    def recent_posted(self, limit: int = 20) -> list[sqlite3.Row]:
        return self.db.execute("""
            SELECT i.uid, i.source, i.kind, i.severity, i.title, i.url, max(p.posted_at) posted_at, p.mode
            FROM posts p JOIN items i ON i.uid = p.uid
            GROUP BY i.uid ORDER BY posted_at DESC LIMIT ?""", (limit,)).fetchall()

    def commit(self) -> None:
        self.db.commit()

    def close(self) -> None:
        self.db.commit()
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.db.close()

    def prune(self, days: int = 0) -> None:
        """Items and posts are kept forever by default (they're your archive).
        With days>0, only `dropped`/`seeded` items older than that are deleted."""
        if days <= 0:
            return
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        self.db.execute("DELETE FROM items WHERE status IN ('dropped','seeded') AND first_seen < ?", (cutoff,))
        self.db.commit()
