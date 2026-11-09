"""Database layer: MySQL/MariaDB (when MYSQL_HOST is set) or SQLite (default, local file).

Tables
  items         one row per unique item (news, CVE, advisory...). `status` = what happened to it:
                  pending  – selected for posting, not yet delivered (retried next run)
                  alerted  – posted as a full alert
                  digest   – posted inside a digest message
                  dropped  – filtered out (keywords / severity / duplicate CVE)
                  seeded   – existed when the source was first added (not posted)
  posts         one row per delivery: channel ('telegram' | 'blog'), target (chat id / page URL),
                message_id (Telegram), mode ('alert' | 'digest' | 'page'), time.
  cves          CVE IDs already alerted, for cross-source de-duplication.
  source_state  per-source polling state (HTTP validators, cursors, failures, backoff).
  meta          small key/value store.

Item primary keys are SHA-1 hashes of the item uid, so long feed GUIDs/URLs fit any MySQL index.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from .models import Alert

DONE_STATUSES = ("alerted", "digest", "dropped", "seeded")
ITEM_COLS = ["id", "uid", "source_key", "source", "kind", "title", "url", "summary", "severity", "score",
             "cves", "products", "tags", "matched", "published", "first_seen", "status", "status_at"]
ITEM_UPDATE = ["title", "url", "summary", "severity", "score", "cves", "products", "tags", "matched",
               "published", "status", "status_at"]
STATE_COLS = ["source_key", "last_attempt", "last_ok", "etag", "last_modified", "cursor", "fail_count",
              "next_retry", "last_error", "last_items", "not_modified"]

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    id TEXT PRIMARY KEY, uid TEXT NOT NULL, source_key TEXT NOT NULL, source TEXT NOT NULL,
    kind TEXT NOT NULL, title TEXT NOT NULL, url TEXT, summary TEXT, severity TEXT, score REAL,
    cves TEXT, products TEXT, tags TEXT, matched TEXT, published TEXT, first_seen TEXT NOT NULL,
    status TEXT NOT NULL, status_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS items_source ON items(source_key);
CREATE INDEX IF NOT EXISTS items_status ON items(status, published);
CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT NOT NULL, channel TEXT NOT NULL,
    target TEXT, message_id INTEGER, mode TEXT NOT NULL, posted_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS posts_item ON posts(item_id, channel);
CREATE INDEX IF NOT EXISTS posts_channel ON posts(channel, posted_at);
CREATE TABLE IF NOT EXISTS cves (cve TEXT PRIMARY KEY, first_alerted TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS source_state (
    source_key TEXT PRIMARY KEY, last_attempt TEXT, last_ok TEXT, etag TEXT, last_modified TEXT,
    cursor TEXT, fail_count INTEGER NOT NULL DEFAULT 0, next_retry TEXT, last_error TEXT,
    last_items INTEGER, not_modified INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""

# MySQL 5.7+/8.x and MariaDB 10.2+. Indexes are declared inline (MySQL has no CREATE INDEX IF NOT EXISTS).
MYSQL_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS items (
        id CHAR(40) NOT NULL PRIMARY KEY, uid TEXT NOT NULL, source_key VARCHAR(191) NOT NULL,
        source VARCHAR(191) NOT NULL, kind VARCHAR(32) NOT NULL, title TEXT NOT NULL, url TEXT,
        summary MEDIUMTEXT, severity VARCHAR(16), score DOUBLE, cves TEXT, products TEXT, tags TEXT,
        matched TEXT, published VARCHAR(32), first_seen VARCHAR(32) NOT NULL,
        status VARCHAR(16) NOT NULL, status_at VARCHAR(32) NOT NULL,
        KEY items_source (source_key), KEY items_status (status, published)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS posts (
        id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, item_id CHAR(40) NOT NULL,
        channel VARCHAR(32) NOT NULL, target VARCHAR(512), message_id BIGINT, mode VARCHAR(16) NOT NULL,
        posted_at VARCHAR(32) NOT NULL,
        KEY posts_item (item_id, channel), KEY posts_channel (channel, posted_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS cves (cve VARCHAR(32) NOT NULL PRIMARY KEY, first_alerted VARCHAR(32) NOT NULL)
       ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS source_state (
        source_key VARCHAR(191) NOT NULL PRIMARY KEY, last_attempt VARCHAR(32), last_ok VARCHAR(32),
        etag VARCHAR(512), last_modified VARCHAR(64), cursor_json TEXT, fail_count INT NOT NULL DEFAULT 0,
        next_retry VARCHAR(32), last_error TEXT, last_items INT, not_modified INT NOT NULL DEFAULT 0
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
    """CREATE TABLE IF NOT EXISTS meta (k VARCHAR(191) NOT NULL PRIMARY KEY, v MEDIUMTEXT)
       ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""",
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def item_id(uid: str) -> str:
    return hashlib.sha1(uid.encode("utf-8")).hexdigest()


def mysql_settings_from_env() -> Optional[dict]:
    host = os.environ.get("MYSQL_HOST", "").strip()
    if not host:
        return None
    return {
        "host": host,
        "port": int(os.environ.get("MYSQL_PORT") or 3306),
        "user": os.environ.get("MYSQL_USER", ""),
        "password": os.environ.get("MYSQL_PASSWORD", ""),
        "database": os.environ.get("MYSQL_DATABASE", ""),
        # on (default): encrypted, certificate not verified (common on shared hosting)
        # verify: encrypted + verify the server certificate · off: plain TCP
        "ssl": (os.environ.get("MYSQL_SSL") or "on").lower(),
    }


class Store:
    """Open with Store("data/state.db") for SQLite, or Store(mysql={...}) / Store.from_env(path)."""

    def __init__(self, path: str | Path | None = None, *, mysql: Optional[dict] = None):
        self.dialect = "mysql" if mysql else "sqlite"
        if mysql:
            self._open_mysql(mysql)
        else:
            if str(path) != ":memory:":
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(path))
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(SQLITE_SCHEMA)
            self.conn.commit()

    @classmethod
    def from_env(cls, sqlite_path: str | Path) -> "Store":
        m = mysql_settings_from_env()
        return cls(mysql=m) if m else cls(sqlite_path)

    # ---- backend plumbing ----------------------------------------------------
    def _open_mysql(self, m: dict) -> None:
        import ssl as _ssl

        import pymysql

        kw: dict[str, Any] = dict(host=m["host"], port=m["port"], user=m["user"], password=m["password"],
                                  database=m["database"], charset="utf8mb4", autocommit=False,
                                  connect_timeout=20, read_timeout=120, write_timeout=120,
                                  cursorclass=pymysql.cursors.DictCursor)
        if m.get("ssl") in ("on", "true", "1", "required"):
            ctx = _ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = _ssl.CERT_NONE
            kw["ssl"] = ctx
        elif m.get("ssl") == "verify":
            kw["ssl"] = _ssl.create_default_context()
        self._mysql_kw = kw
        self.conn = pymysql.connect(**kw)
        with self.conn.cursor() as c:
            c.execute("SET SESSION time_zone = '+00:00'")
            for ddl in MYSQL_SCHEMA:
                c.execute(ddl)
        self.conn.commit()

    def _sql(self, sql: str) -> str:
        if self.dialect == "mysql":
            sql = sql.replace("?", "%s").replace("INSERT OR IGNORE", "INSERT IGNORE")
        return sql

    def execute(self, sql: str, params: Iterable = ()) -> int:
        sql = self._sql(sql)
        if self.dialect == "sqlite":
            return self.conn.execute(sql, tuple(params)).rowcount
        with self.conn.cursor() as c:
            return c.execute(sql, tuple(params))

    def executemany(self, sql: str, rows: list) -> None:
        if not rows:
            return
        sql = self._sql(sql)
        if self.dialect == "sqlite":
            self.conn.executemany(sql, rows)
        else:
            with self.conn.cursor() as c:
                c.executemany(sql, rows)

    def query(self, sql: str, params: Iterable = ()) -> list[dict]:
        sql = self._sql(sql)
        if self.dialect == "sqlite":
            return [dict(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]
        with self.conn.cursor() as c:
            c.execute(sql, tuple(params))
            return list(c.fetchall())

    def one(self, sql: str, params: Iterable = ()) -> Optional[dict]:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql: str, params: Iterable = ()) -> Any:
        r = self.one(sql, params)
        return next(iter(r.values())) if r else None

    def _upsert(self, table: str, cols: list[str], key: str, update: list[str]) -> str:
        ph = ",".join("?" * len(cols))
        if self.dialect == "mysql":
            sets = ", ".join(f"{c}=VALUES({c})" for c in update)
            return f"INSERT INTO {table} ({','.join(cols)}) VALUES ({ph}) ON DUPLICATE KEY UPDATE {sets}"
        sets = ", ".join(f"{c}=excluded.{c}" for c in update)
        return f"INSERT INTO {table} ({','.join(cols)}) VALUES ({ph}) ON CONFLICT({key}) DO UPDATE SET {sets}"

    def ping(self) -> None:
        """Reconnect a MySQL connection dropped by the server's wait_timeout (long-running mode)."""
        if self.dialect == "mysql":
            import pymysql
            try:
                self.conn.ping()
            except pymysql.err.Error:
                self.conn = pymysql.connect(**self._mysql_kw)

    def commit(self) -> None:
        self.conn.commit()

    def rollback(self) -> None:
        self.conn.rollback()

    def close(self) -> None:
        self.conn.commit()
        if self.dialect == "sqlite":
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.conn.close()

    # ---- items -------------------------------------------------------------
    def is_seen(self, uid: str) -> bool:
        """True if the item was already handled (pending items are retried)."""
        r = self.one("SELECT status FROM items WHERE id=?", (item_id(uid),))
        return r is not None and r["status"] in DONE_STATUSES

    def item_status(self, uid: str) -> Optional[str]:
        r = self.one("SELECT status FROM items WHERE id=?", (item_id(uid),))
        return r["status"] if r else None

    def source_known(self, source_key: str) -> bool:
        return self.one("SELECT 1 AS x FROM items WHERE source_key=? LIMIT 1", (source_key,)) is not None

    def save_item(self, a: Alert, source_key: str, status: str) -> None:
        now = _now()
        self.execute(self._upsert("items", ITEM_COLS, "id", ITEM_UPDATE), (
            item_id(a.uid), a.uid, source_key, a.source, a.kind, a.title, a.url, a.summary, a.severity,
            a.score, json.dumps(a.cves), json.dumps(a.products), json.dumps(a.tags),
            json.dumps(a.matched_keywords), _iso(a.published), now, status, now))

    def set_status(self, uid: str, status: str) -> None:
        self.execute("UPDATE items SET status=?, status_at=? WHERE id=?", (status, _now(), item_id(uid)))

    @staticmethod
    def row_to_alert(r: dict) -> Alert:
        pub = datetime.fromisoformat(r["published"]) if r.get("published") else None
        return Alert(uid=r["uid"], source=r["source"], kind=r["kind"], title=r["title"], url=r["url"] or "",
                     summary=r["summary"] or "", published=pub, score=r["score"], severity=r["severity"],
                     cves=json.loads(r["cves"] or "[]"), products=json.loads(r["products"] or "[]"),
                     tags=json.loads(r["tags"] or "[]"), matched_keywords=json.loads(r["matched"] or "[]"))

    def pending_items(self) -> list[tuple[str, Alert]]:
        """Items selected for posting whose delivery hasn't succeeded yet."""
        rows = self.query("SELECT * FROM items WHERE status='pending' ORDER BY first_seen")
        return [(r["source_key"], self.row_to_alert(r)) for r in rows]

    def delivered_items(self, since_iso: str) -> list[dict]:
        """Alerted + digest items first seen since `since_iso` (for the blog), newest first."""
        rows = self.query("""SELECT * FROM items WHERE status IN ('alerted','digest') AND first_seen >= ?
                             ORDER BY COALESCE(published, first_seen) DESC, id""", (since_iso,))
        for r in rows:
            r["alert"] = self.row_to_alert(r)
        return rows

    # ---- posts -------------------------------------------------------------
    def record_posts(self, uids: Iterable[str], channel: str, mode: str,
                     deliveries: list[tuple[str, Optional[int]]]) -> None:
        """deliveries = [(target, message_id), ...] returned by the sender."""
        now = _now()
        rows = [(item_id(uid), channel, target, mid, mode, now) for uid in uids for target, mid in deliveries]
        self.executemany("INSERT INTO posts (item_id, channel, target, message_id, mode, posted_at) "
                         "VALUES (?,?,?,?,?,?)", rows)

    def was_posted(self, uid: str, channel: str = "telegram") -> bool:
        return self.one("SELECT 1 AS x FROM posts WHERE item_id=? AND channel=? LIMIT 1",
                        (item_id(uid), channel)) is not None

    def posted_ids(self, channel: str) -> set[str]:
        return {r["item_id"] for r in self.query("SELECT DISTINCT item_id FROM posts WHERE channel=?", (channel,))}

    # ---- CVE de-dup --------------------------------------------------------
    def cve_alerted(self, cve: str) -> bool:
        return self.one("SELECT 1 AS x FROM cves WHERE cve=?", (cve,)) is not None

    def mark_cves(self, cves: list[str]) -> None:
        now = _now()
        self.executemany("INSERT OR IGNORE INTO cves (cve, first_alerted) VALUES (?,?)", [(c, now) for c in cves])

    # ---- source polling state ------------------------------------------------
    def get_source_state(self, key: str) -> dict:
        r = self.one("SELECT * FROM source_state WHERE source_key=?", (key,))
        if not r:
            return {"source_key": key, "fail_count": 0, "not_modified": 0, "cursor": {}}
        raw = r.pop("cursor_json", None) if "cursor_json" in r else r.pop("cursor", None)
        r["cursor"] = json.loads(raw or "{}")
        return r

    def save_source_state(self, st: dict) -> None:
        vals = [json.dumps(st.get("cursor") or {}) if c == "cursor" else st.get(c) for c in STATE_COLS]
        if vals[STATE_COLS.index("fail_count")] is None:
            vals[STATE_COLS.index("fail_count")] = 0
        if vals[STATE_COLS.index("not_modified")] is None:
            vals[STATE_COLS.index("not_modified")] = 0
        cols = [("cursor_json" if (c == "cursor" and self.dialect == "mysql") else c) for c in STATE_COLS]
        self.execute(self._upsert("source_state", cols, "source_key", cols[1:]), vals)

    def source_health(self) -> list[dict]:
        return self.query("""SELECT source_key, last_ok, fail_count, next_retry, last_error, not_modified
                             FROM source_state ORDER BY fail_count DESC, source_key""")

    # ---- meta --------------------------------------------------------------
    def get_meta(self, k: str) -> Optional[str]:
        r = self.one("SELECT v FROM meta WHERE k=?", (k,))
        return r["v"] if r else None

    def set_meta(self, k: str, v: str) -> None:
        self.execute(self._upsert("meta", ["k", "v"], "k", ["v"]), (k, v))

    # ---- queries / maintenance ----------------------------------------------
    def stats(self) -> dict:
        day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        by = lambda col: {r["k"]: r["n"] for r in self.query(  # noqa: E731
            f"SELECT {col} AS k, count(*) AS n FROM items GROUP BY {col}")}
        return {
            "items_total": self.scalar("SELECT count(*) AS n FROM items"),
            "by_status": by("status"),
            "by_kind": by("kind"),
            "posts_total": self.scalar("SELECT count(*) AS n FROM posts WHERE channel='telegram'"),
            "posts_24h": self.scalar("SELECT count(*) AS n FROM posts WHERE channel='telegram' AND posted_at >= ?",
                                     (day_ago,)),
            "blog_pages": self.scalar("SELECT count(DISTINCT item_id) AS n FROM posts WHERE channel='blog'"),
            "top_sources_posted": [(r["source"], r["n"]) for r in self.query(
                """SELECT i.source AS source, count(DISTINCT p.item_id) AS n FROM posts p
                   JOIN items i ON i.id = p.item_id WHERE p.channel='telegram'
                   GROUP BY i.source ORDER BY n DESC LIMIT 10""")],
        }

    def recent_posted(self, limit: int = 20) -> list[dict]:
        return self.query("""
            SELECT i.uid, i.source, i.kind, i.severity, i.title, i.url, x.posted_at, x.mode
            FROM items i JOIN (SELECT item_id, max(posted_at) AS posted_at, min(mode) AS mode
                               FROM posts WHERE channel='telegram' GROUP BY item_id) x ON x.item_id = i.id
            ORDER BY x.posted_at DESC LIMIT ?""", (int(limit),))

    def prune(self, days: int = 0) -> None:
        """Items and posts are kept forever by default (they're your archive).
        With days>0, only `dropped`/`seeded` items older than that are deleted."""
        if days <= 0:
            return
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        self.execute("DELETE FROM items WHERE status IN ('dropped','seeded') AND first_seen < ?", (cutoff,))
        self.commit()
