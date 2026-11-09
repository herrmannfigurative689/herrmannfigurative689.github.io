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


@pytest.fixture
def env(tmp_path, monkeypatch):
    items = {"nvd": [], "github": []}
    monkeypatch.setitem(sources.FETCHERS, "nvd", lambda *a: list(items["nvd"]))
    monkeypatch.setitem(sources.FETCHERS, "github", lambda *a: list(items["github"]))
    monkeypatch.setattr(pipeline, "FETCHERS", sources.FETCHERS)
    cfg = dict(DEFAULTS, sources=[{"type": "nvd"}, {"type": "github"}], secrets={}, filters=_filters())
    return cfg, Store(tmp_path / "s.db"), items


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
    row = store.db.execute("SELECT status FROM items WHERE uid='nvd:CVE-2'").fetchone()
    assert row["status"] == "pending"            # news kept in DB despite failed delivery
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
    q = lambda sql: store.db.execute(sql).fetchone()[0]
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
