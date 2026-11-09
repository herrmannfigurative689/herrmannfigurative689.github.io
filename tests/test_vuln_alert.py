import os
from datetime import datetime, timezone

import pytest

from vuln_alert import pipeline, sources
from vuln_alert.config import DEFAULTS
from vuln_alert.models import Alert, extract_cves
from vuln_alert.store import Store
from vuln_alert.telegram import format_alert, format_digest

NOW = datetime.now(timezone.utc)

RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>Critical flaw CVE-2026-1111 &amp; more</title><link>https://e.x/1</link>
<guid>g1</guid><description>&lt;p&gt;RCE in Foo&lt;/p&gt;</description><pubDate>Mon, 09 Nov 2026 01:00:00 +0000</pubDate></item>
</channel></rss>"""
ATOM = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><id>a1</id>
<title>Atom entry</title><link rel="alternate" href="https://e.x/a"/><updated>2026-11-08T10:00:00Z</updated>
<summary>sum</summary></entry></feed>"""
RDF = b"""<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<item rdf:about="https://e.x/dsa"><title>DSA-1 foo</title><link>https://e.x/dsa</link><dc:date>2026-11-08</dc:date></item></rdf:RDF>"""


def test_parse_feeds():
    r = sources.parse_feed(RSS)[0]
    assert r["id"] == "g1" and r["link"] == "https://e.x/1"
    a = sources.parse_feed(ATOM)[0]
    assert a["link"] == "https://e.x/a" and a["published"].startswith("2026")
    d = sources.parse_feed(RDF)[0]
    assert d["title"] == "DSA-1 foo" and d["published"] == "2026-11-08"


def test_xml_entity_bomb_rejected():
    bomb = b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><rss><channel><item><title>&b;</title></item></channel></rss>'
    with pytest.raises(Exception):
        sources.parse_feed(bomb)


def test_extract_cves_dedup_upper():
    assert extract_cves("cve-2026-1234 and CVE-2026-1234, CVE-2025-99999") == ["CVE-2026-1234", "CVE-2025-99999"]


def test_format_escapes_html():
    a = Alert(uid="x", source="S<", kind="news", title="<script>", url='https://e.x/?a="b"', summary="a & b")
    m = format_alert(a)
    assert "<script>" not in m and "&lt;script&gt;" in m and "a &amp; b" in m and "&quot;b&quot;" in m


def test_digest_chunks_under_limit():
    alerts = [Alert(uid=str(i), source="NVD", kind="cve", title="T" * 140, url="https://e.x/" + str(i)) for i in range(200)]
    chunks = format_digest(alerts, "d")
    assert len(chunks) > 1 and all(len(c) <= 4096 for c in chunks)


def _filters(**kw):
    f = dict(DEFAULTS["filters"]); f.update(kw); return f


def test_classify_rules():
    f = _filters(news_keywords=["vulnerab"], watchlist=["fortinet"])
    hi = Alert(uid="1", source="NVD", kind="cve", title="CVE-1", url="", severity="HIGH", cves=["CVE-1"])
    lo = Alert(uid="2", source="NVD", kind="cve", title="CVE-2", url="", severity="LOW", cves=["CVE-2"])
    lo_watch = Alert(uid="3", source="NVD", kind="cve", title="CVE-3", url="", severity="LOW", products=["Fortinet FortiOS"])
    news_off = Alert(uid="4", source="N", kind="news", title="Company earnings", url="")
    news_on = Alert(uid="5", source="N", kind="news", title="New vulnerability in X", url="")
    kev = Alert(uid="6", source="KEV", kind="kev", title="x", url="")
    assert pipeline.classify(hi, f, None) == "alert"
    assert pipeline.classify(lo, f, None) == "digest"
    assert pipeline.classify(lo_watch, f, None) == "alert" and lo_watch.matched_keywords == ["fortinet"]
    assert pipeline.classify(news_off, f, None) == "drop"
    assert pipeline.classify(news_on, f, None) == "alert"
    assert pipeline.classify(kev, f, None) == "alert"
    assert pipeline.classify(hi, _filters(exclude=["cve-1"]), None) == "drop"


class FakeTG:
    def __init__(self, fail=False):
        self.msgs, self.fail = [], fail

    def send(self, text):
        if self.fail:
            raise RuntimeError("boom")
        self.msgs.append(text)
        return [("chat1", len(self.msgs))]


def _make_store(kind, tmp_path):
    if kind == "sqlite":
        return Store(tmp_path / "s.db")
    # MySQL/MariaDB: set VA_TEST_MYSQL=host:port:user:password:database (tables are dropped!)
    spec = os.environ.get("VA_TEST_MYSQL")
    if not spec:
        pytest.skip("VA_TEST_MYSQL not set")
    host, port, user, pw, db = spec.split(":")
    import pymysql
    c = pymysql.connect(host=host, port=int(port), user=user, password=pw, database=db)
    with c.cursor() as cur:
        for t in ("posts", "items", "cves", "source_state", "meta"):
            cur.execute(f"DROP TABLE IF EXISTS {t}")
    c.close()
    return Store(mysql={"host": host, "port": int(port), "user": user, "password": pw, "database": db, "ssl": "off"})


@pytest.fixture(params=["sqlite", "mysql"])
def env(request, tmp_path, monkeypatch):
    items = {"nvd": [], "github": []}
    monkeypatch.setitem(sources.FETCHERS, "nvd", lambda *a: list(items["nvd"]))
    monkeypatch.setitem(sources.FETCHERS, "github", lambda *a: list(items["github"]))
    monkeypatch.setattr(pipeline, "FETCHERS", sources.FETCHERS)
    cfg = dict(DEFAULTS, sources=[{"type": "nvd", "min_interval_minutes": 0}, {"type": "github"}],
               secrets={}, filters=_filters())
    store = _make_store(request.param, tmp_path)
    yield cfg, store, items
    store.close()


def cve(i, sev="CRITICAL", src="nvd"):
    return Alert(uid=f"{src}:CVE-{i}", source=src, kind="cve" if src == "nvd" else "advisory",
                 title=f"CVE-{i}", url="u", severity=sev, cves=[f"CVE-{i}"], published=NOW)


def test_seed_then_alert_new_only(env):
    cfg, store, items = env
    items["nvd"] = [cve(1)]
    tg = FakeTG()
    r = pipeline.run_once(cfg, store, tg)
    assert r.seeded == 1 and tg.msgs == []
    items["nvd"] = [cve(1), cve(2)]
    r = pipeline.run_once(cfg, store, tg)
    assert [a.uid for a in r.sent] == ["nvd:CVE-2"] and len(tg.msgs) == 1
    assert pipeline.run_once(cfg, store, tg).sent == []  # nothing new


def test_cross_source_cve_dedupe(env):
    cfg, store, items = env
    pipeline.run_once(cfg, store, FakeTG())  # seeds nothing -> but marks sources unknown still
    items["nvd"] = [cve(0)]; items["github"] = [cve(0, src="github")]
    pipeline.run_once(cfg, store, FakeTG())  # seed both sources
    items["nvd"] = [cve(0), cve(5)]; items["github"] = [cve(0, src="github"), cve(5, src="github")]
    tg = FakeTG()
    r = pipeline.run_once(cfg, store, tg)
    assert len(r.sent) == 1 and len(tg.msgs) == 1


def test_failed_send_is_retried(env):
    cfg, store, items = env
    items["nvd"] = [cve(1)]
    pipeline.run_once(cfg, store, FakeTG())
    items["nvd"] = [cve(1), cve(2)]
    with pytest.raises(RuntimeError):
        pipeline.run_once(cfg, store, FakeTG(fail=True))
    assert store.item_status("nvd:CVE-2") == "pending"            # news kept in DB despite failed delivery
    tg = FakeTG()
    r = pipeline.run_once(cfg, store, tg)
    assert [a.uid for a in r.sent] == ["nvd:CVE-2"]
    assert store.was_posted("nvd:CVE-2")


def test_overflow_goes_to_digest_and_archive(env):
    cfg, store, items = env
    cfg["max_alerts_per_run"] = 2
    items["nvd"] = [cve(0)]
    pipeline.run_once(cfg, store, FakeTG())
    items["nvd"] = [cve(i) for i in range(1, 6)] + [cve(9, sev="LOW")]
    tg = FakeTG()
    r = pipeline.run_once(cfg, store, tg)
    assert len(r.sent) == 2 and len(r.digest) == 4 and len(tg.msgs) == 3
    q = lambda sql: store.scalar(sql)
    assert q("SELECT count(*) FROM items WHERE status='alerted'") == 2
    assert q("SELECT count(*) FROM items WHERE status='digest'") == 4
    assert q("SELECT count(*) FROM posts WHERE mode='digest'") == 4          # one row per item
    assert q("SELECT count(DISTINCT message_id) FROM posts WHERE mode='digest'") == 1
    assert store.was_posted("nvd:CVE-1")


def test_failing_source_does_not_block_others(env, monkeypatch):
    cfg, store, items = env
    def boom(*a): raise ConnectionError("down")
    monkeypatch.setitem(sources.FETCHERS, "github", boom)
    items["nvd"] = [cve(1)]
    r = pipeline.run_once(cfg, store, FakeTG())
    assert "github" in r.errors and r.seeded == 1


def test_dropped_items_are_stored(env):
    cfg, store, items = env
    cfg["filters"] = _filters(low_severity_digest=False)
    items["nvd"] = [cve(0)]
    pipeline.run_once(cfg, store, FakeTG())
    items["nvd"] = [cve(0), cve(7, sev="LOW")]
    pipeline.run_once(cfg, store, FakeTG())
    st = store.stats()
    assert st["by_status"] == {"seeded": 1, "dropped": 1} and st["posts_total"] == 0


def test_dry_run_writes_nothing(env, capsys):
    cfg, store, items = env
    items["nvd"] = [cve(1)]
    pipeline.run_once(cfg, store, None, dry_run=True, force_send=True)
    assert "CVE-1" in capsys.readouterr().out
    assert store.stats()["items_total"] == 0


def test_keyword_word_boundaries():
    m = pipeline._kw_match
    kws = ["rce", "patch", "vulnerab", "bug", "poc", "palo alto"]
    assert m("open source software", kws) == []
    assert m("dispatch and debug the pocket", kws) == []
    assert m("rce bug fixed in patches", kws) == ["rce", "patch", "bug"]
    assert m("new vulnerabilities in palo alto pan-os; poc released", kws) == ["vulnerab", "poc", "palo alto"]


# ------------------------------------------------------------------ rate limiting
def test_min_interval_skips_source(env):
    cfg, store, items = env
    cfg["sources"][0]["min_interval_minutes"] = 120
    items["nvd"] = [cve(1)]
    r1 = pipeline.run_once(cfg, store, FakeTG())
    r2 = pipeline.run_once(cfg, store, FakeTG())
    assert "nvd" not in r1.skipped and "nvd" in r2.skipped and "github" not in r2.skipped


def test_failure_backoff_and_health_message(env, monkeypatch):
    cfg, store, items = env
    def boom(*a): raise ConnectionError("down")
    monkeypatch.setitem(sources.FETCHERS, "github", boom)
    tg = FakeTG()
    pipeline.run_once(cfg, store, tg)
    st = store.get_source_state("github")
    assert st["fail_count"] == 1 and st["next_retry"]
    r = pipeline.run_once(cfg, store, tg)
    assert "github" in r.skipped                     # backing off, not hammering
    # simulate many failures then recovery
    st["fail_count"], st["next_retry"] = pipeline.FAIL_NOTIFY_AT - 1, None
    store.save_source_state(st); store.commit()
    pipeline.run_once(cfg, store, tg)
    assert any("Source failing" in m for m in tg.msgs)
    st = store.get_source_state("github"); st["next_retry"] = None
    store.save_source_state(st); store.commit()
    monkeypatch.setitem(sources.FETCHERS, "github", lambda *a: [])
    pipeline.run_once(cfg, store, tg)
    assert any("recovered" in m for m in tg.msgs) and store.get_source_state("github")["fail_count"] == 0


def test_rate_limited_retry_after_respected(env, monkeypatch):
    cfg, store, items = env
    def limited(*a): raise sources.RateLimited("u", 3600)
    monkeypatch.setitem(sources.FETCHERS, "github", limited)
    pipeline.run_once(cfg, store, FakeTG())
    nr = datetime.fromisoformat(store.get_source_state("github")["next_retry"])
    assert (nr - datetime.now(timezone.utc)).total_seconds() > 3500


def test_conditional_get_sends_validators_and_handles_304(monkeypatch):
    seen = {}
    class R:
        def __init__(self, code, headers=None): self.status_code, self.headers = code, headers or {}
        def raise_for_status(self): pass
    class S:
        def get(self, url, timeout, headers, **kw):
            seen.update(headers)
            return R(304) if "If-None-Match" in headers else R(200, {"ETag": '"v1"', "Last-Modified": "x"})
    st = {}
    assert sources._get(S(), "u", state=st) is not None and st["etag"] == '"v1"'
    assert sources._get(S(), "u", state=st) is None and st["_not_modified"] and seen["If-None-Match"] == '"v1"'


def test_pending_items_retried_even_if_feed_returns_304(env):
    cfg, store, items = env
    items["nvd"] = [cve(1)]
    pipeline.run_once(cfg, store, FakeTG())
    items["nvd"] = [cve(1), cve(2)]
    with pytest.raises(RuntimeError):
        pipeline.run_once(cfg, store, FakeTG(fail=True))
    items["nvd"] = []                           # feed now "unchanged" -> returns nothing
    tg = FakeTG()
    r = pipeline.run_once(cfg, store, tg)
    assert [a.uid for a in r.sent] == ["nvd:CVE-2"] and store.was_posted("nvd:CVE-2")


def test_telegram_pacing_per_chat(monkeypatch):
    from vuln_alert import telegram
    sleeps = []
    monkeypatch.setattr(telegram.time, "sleep", lambda s: sleeps.append(s))
    class Resp:
        status_code = 200
        def json(self): return {"ok": True, "result": {"message_id": 1}}
    tg = telegram.Telegram("t", ["-100", "42"])
    tg.s.post = lambda *a, **k: Resp()
    tg.send("a"); tg.send("b")
    assert tg._interval("-100") >= 3 and tg._interval("42") <= 1.1   # 20/min groups, 1/s private
    assert any(s > 2.5 for s in sleeps)


def test_x_since_id_and_daily_budget(monkeypatch):
    calls = []
    class R:
        def __init__(self, n): self.n = n
        def json(self):
            return {"data": [{"id": str(100 + i), "text": "CVE-2026-1 exploited", "author_id": "1"} for i in range(self.n)],
                    "includes": {"users": [{"id": "1", "username": "u"}]}, "meta": {"newest_id": "199"}}
    monkeypatch.setattr(sources, "_get", lambda s, url, params=None, **k: calls.append(dict(params)) or R(params["max_results"]))
    cfg = {"queries": ["q1", "q2", "q3"], "max_results": 25, "max_reads_per_day": 40}
    st = {}
    out = sources.fetch_x(cfg, sources.timedelta(hours=24), {"x_bearer_token": "t"}, st)
    assert st["cursor"]["reads"] <= 40 and len(calls) == 2 and len(out) == 40   # 25 + 15, third query skipped
    calls.clear()
    st["cursor"]["reads"] = 0
    sources.fetch_x(cfg, sources.timedelta(hours=24), {"x_bearer_token": "t"}, st)
    assert calls[0]["since_id"] == "199" and "start_time" not in calls[0]


# ------------------------------------------------------------------ blog
def _seed_site_data(store):
    t = datetime(2026, 11, 9, 10, 0, tzinfo=timezone.utc)
    items = [
        (Alert(uid="nvd:CVE-2026-1", source="NVD", kind="cve", title="CVE-2026-1 — Acme Router", url="https://nvd/1",
               summary="RCE in Acme", severity="CRITICAL", score=9.8, cves=["CVE-2026-1"], products=["Acme Router"],
               published=t), "nvd", "alerted"),
        (Alert(uid="kev:CVE-2026-1", source="CISA KEV", kind="kev", title="CVE-2026-1 — Acme Router RCE",
               url="https://nvd/1", summary="exploited", severity="CRITICAL", cves=["CVE-2026-1"], published=t),
         "cisa_kev", "alerted"),
        (Alert(uid="rss:x:1", source="BleepingComputer", kind="news", title="Hackers exploit Acme <b>router</b> flaw",
               url="javascript:alert(1)", summary="CVE-2026-1 exploited", cves=["CVE-2026-1"], published=t), "rss:x", "alerted"),
        (Alert(uid="nvd:CVE-2026-2", source="NVD", kind="cve", title="CVE-2026-2", url="https://nvd/2",
               severity="LOW", cves=["CVE-2026-2"], published=t), "nvd", "digest"),
        (Alert(uid="nvd:CVE-2026-3", source="NVD", kind="cve", title="CVE-2026-3", url="https://nvd/3",
               severity="LOW", cves=["CVE-2026-3"], published=t), "nvd", "dropped"),
    ]
    for a, key, status in items:
        store.save_item(a, key, status)
    store.commit()


def test_build_site(env, tmp_path):
    from vuln_alert.site import build_site
    _, store, _ = env
    _seed_site_data(store)
    out = tmp_path / "site"
    r1 = build_site(store, out, base_url="https://u.github.io/repo")
    cve = (out / "cve/CVE-2026-1.html").read_text()
    assert "Actively exploited" in cve and "Acme Router" in cve and "BleepingComputer" in cve
    news = next((out / "news").glob("*.html")).read_text()
    assert "javascript:" not in news and "&lt;b&gt;router" in news       # sanitised + escaped
    assert 'href="/repo/cve/CVE-2026-1.html"' in news                    # project-pages base path
    day = (out / "day/2026-11-09.html").read_text()
    assert "CVE-2026-2" in day and "CVE-2026-3" not in day              # digest yes, dropped no
    assert not (out / "cve/CVE-2026-2.html").exists()                  # digest-only CVE: no page
    for f in ("index.html", "kev.html", "feed.xml", "sitemap.xml", "search.json", "build.json", "assets/style.css"):
        assert (out / f).exists(), f
    # blog posts recorded once; identical DB -> identical hash (no needless deploys)
    assert r1["new_blog_posts"] == 3 and store.was_posted("rss:x:1", "blog")
    r2 = build_site(store, out, base_url="https://u.github.io/repo")
    assert r2["new_blog_posts"] == 0 and r2["hash"] == r1["hash"]


def test_telegram_alert_links_to_blog():
    from vuln_alert.site import page_url_for
    a = Alert(uid="nvd:CVE-2026-1", source="NVD", kind="cve", title="t", url="https://nvd/1", cves=["CVE-2026-1"])
    u = page_url_for(a, "https://u.github.io/repo")
    assert u == "https://u.github.io/repo/cve/CVE-2026-1.html"
    assert 'href="https://u.github.io/repo/cve/CVE-2026-1.html">Blog' in format_alert(a, u)


def test_overflowed_alerts_still_get_blog_pages(env, tmp_path):
    from vuln_alert.site import build_site
    _, store, _ = env
    t = datetime(2026, 11, 9, tzinfo=timezone.utc)
    store.save_item(Alert(uid="nvd:CVE-2026-9", source="NVD", kind="cve", title="CVE-2026-9", url="https://n",
                          severity="CRITICAL", cves=["CVE-2026-9"], published=t), "nvd", "digest")
    store.commit()
    build_site(store, tmp_path / "s", base_url="https://u.github.io/r")
    assert (tmp_path / "s/cve/CVE-2026-9.html").exists()


def test_placeholder_values_count_as_unset(monkeypatch, tmp_path):
    from vuln_alert.config import load_config
    from vuln_alert.store import mysql_settings_from_env
    for k in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "TELEGRAM_THREAD_ID", "MYSQL_HOST", "NVD_API_KEY"):
        monkeypatch.setenv(k, "CHANGE_ME")
    cfgf = tmp_path / "c.yaml"; cfgf.write_text("sources: []\n")
    sec = load_config(cfgf)["secrets"]
    assert sec["telegram_token"] == "" and sec["telegram_chat_ids"] == [] and sec["telegram_thread_id"] is None
    assert sec["nvd_api_key"] == "" and mysql_settings_from_env() is None
    monkeypatch.setenv("MYSQL_HOST", "db.example.com"); monkeypatch.setenv("MYSQL_PORT", "CHANGE_ME")
    assert mysql_settings_from_env()["port"] == 3306


def test_ftp_deploy_incremental(tmp_path):
    pytest.importorskip("pyftpdlib")
    import threading
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer
    from vuln_alert.deploy import deploy
    root = tmp_path / "server"; (root / "site").mkdir(parents=True)
    auth = DummyAuthorizer(); auth.add_user("u", "p", str(root), perm="elradfmwMT")
    handler = type("H", (FTPHandler,), {"authorizer": auth})
    srv = FTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, kwargs={"timeout": 0.2}, daemon=True).start()
    try:
        s = {"host": "127.0.0.1", "port": srv.address[1], "user": "u", "password": "p", "dir": "/site", "tls": "off"}
        site = tmp_path / "build"; (site / "cve").mkdir(parents=True)
        def write(files):
            import hashlib, json as j
            for p, c in files.items():
                (site / p).write_text(c)
            for p in list(site.rglob("*")):
                if p.is_file() and str(p.relative_to(site)) not in files and p.name not in ("manifest.json", "build.json"):
                    p.unlink()
            m = {p: hashlib.sha256(c.encode()).hexdigest() for p, c in files.items()}
            (site / "build.json").write_text("{}")
            m["build.json"] = "x"
            (site / "manifest.json").write_text(j.dumps({"files": m}))
        write({"index.html": "v1", "cve/A.html": "a", "cve/B.html": "b"})
        r1 = deploy(site, s)
        assert r1["uploaded"] == 5 and (root / "site/cve/A.html").read_text() == "a"
        write({"index.html": "v2", "cve/A.html": "a", "cve/C.html": "c"})       # change, keep, add, delete
        r2 = deploy(site, s)
        assert r2 == {**r2, "uploaded": 4, "deleted": 1}
        assert (root / "site/index.html").read_text() == "v2" and not (root / "site/cve/B.html").exists()
        assert deploy(site, s)["uploaded"] == 2                                  # nothing changed
    finally:
        srv.close_all()
