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
