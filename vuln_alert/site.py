"""Static blog generator (GitHub Pages) built from the items database.

Pages
  /index.html                    latest posts
  /cve/CVE-YYYY-NNNN.html        one page per alerted CVE, combining every source that mentioned it
  /news/<date>-<slug>.html       one page per alerted news / vendor / exploit / social item
  /day/YYYY-MM-DD.html           daily roundup of everything delivered that day (alerts + digest)
  /kev.html /critical.html /news.html /archive.html /search.html
  /feed.xml (Atom) /sitemap.xml /search.json /build.json (content hash, used to skip no-op deploys)

Every item that gets a page is recorded in `posts` with channel='blog', target=<page URL>.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from jinja2 import Environment, PackageLoader, select_autoescape

from .models import SEVERITY_ORDER, Alert
from .store import Store, item_id

log = logging.getLogger(__name__)

CVE_KINDS = ("cve", "advisory", "kev")
PAGE_KINDS = ("news", "vendor", "exploit", "social")
SEV_CLASS = {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med", "LOW": "low"}


def slugify(text: str, max_len: int = 60) -> str:
    t = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    t = re.sub(r"[^a-zA-Z0-9]+", "-", t).strip("-").lower()
    return t[:max_len].rstrip("-") or "item"


def news_path(a: Alert) -> str:
    d = (a.published or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    return f"news/{d}-{slugify(a.title)}-{item_id(a.uid)[:6]}.html"


def cve_path(cve: str) -> str:
    return f"cve/{cve.upper()}.html"


def page_path_for(a: Alert) -> Optional[str]:
    """Where an alerted item lives on the blog (None if it has no page)."""
    if a.kind in CVE_KINDS and a.cves:
        return cve_path(a.cves[0])
    if a.kind in PAGE_KINDS or a.kind in CVE_KINDS:
        return news_path(a)
    return None


def page_url_for(a: Alert, base_url: str) -> Optional[str]:
    p = page_path_for(a)
    return base_url.rstrip("/") + "/" + p if p and base_url else None


@dataclass
class CveInfo:
    cve: str
    items: list = field(default_factory=list)       # all delivered items mentioning this CVE
    primary: Optional[Alert] = None                 # best description source (NVD > GHSA > KEV > other)
    severity: Optional[str] = None
    score: Optional[float] = None
    kev: Optional[Alert] = None
    products: list = field(default_factory=list)
    news: list = field(default_factory=list)
    first_seen: Optional[datetime] = None
    alerted: bool = False

    @property
    def title(self) -> str:
        if self.kev:
            return self.kev.title
        if self.primary and self.primary.kind == "advisory" and " — " in self.primary.title:
            return f"{self.cve} — {self.primary.title.split(' — ', 1)[1]}"
        prod = f" — {self.products[0]}" if self.products else ""
        return f"{self.cve}{prod}"

    @property
    def sev_class(self) -> str:
        return "kev" if self.kev else SEV_CLASS.get(self.severity or "", "none")


def is_featured(status: str, a: Alert) -> bool:
    """Gets its own blog page: everything sent as a full alert, plus alert-worthy items that only
    went into a Telegram digest because a run hit max_alerts_per_run (the blog has no such limit)."""
    if status == "alerted":
        return True
    return status == "digest" and (a.kind in ("kev", *PAGE_KINDS) or bool(a.matched_keywords)
                                   or a.severity in ("CRITICAL", "HIGH"))


def safe_url(u: Optional[str]) -> str:
    u = (u or "").strip()
    return u if re.match(r"^https?://", u, re.I) else ""


def _dt(v: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(v) if v else None


def build_site(store: Store, out_dir: str | Path, *, base_url: str = "", site_cfg: Optional[dict] = None,
               record: bool = True) -> dict:
    """Render the whole site into out_dir. Returns {"hash", "pages", "new_blog_posts"}."""
    site_cfg = site_cfg or {}
    out = Path(out_dir)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    base_url = (base_url or site_cfg.get("base_url") or "").rstrip("/")
    root = (urlparse(base_url).path.rstrip("/") + "/") if base_url else "/"
    retention = int(site_cfg.get("retention_days", 365))
    since = (datetime.now(timezone.utc) - timedelta(days=retention)).isoformat()

    rows = store.delivered_items(since)
    cves: dict[str, CveInfo] = {}
    pages: list[dict] = []             # news-like item pages
    by_day: dict[str, list] = defaultdict(list)

    for r in rows:
        a: Alert = r["alert"]
        a.url = safe_url(a.url)  # feeds are untrusted: never emit javascript:/data: links
        r["featured"] = is_featured(r["status"], a)
        when = a.published or _dt(r["first_seen"])
        r["when"] = when
        r["day"] = when.strftime("%Y-%m-%d")
        by_day[r["day"]].append(r)
        for c in a.cves:
            info = cves.setdefault(c, CveInfo(cve=c))
            info.items.append(r)
            if r["featured"]:
                info.alerted = True
            if info.first_seen is None or (when and when < info.first_seen):
                info.first_seen = when
            if a.kind == "kev":
                info.kev = a
            if a.kind in PAGE_KINDS:
                info.news.append(r)
            rank = {"cve": 3, "advisory": 2, "kev": 1}.get(a.kind, 0)
            cur = {"cve": 3, "advisory": 2, "kev": 1}.get(info.primary.kind, 0) if info.primary else -1
            if rank > cur:
                info.primary = a
            if a.score is not None and (info.score is None or a.score > info.score):
                info.score = a.score
            if a.severity and SEVERITY_ORDER.get(a.severity, -1) > SEVERITY_ORDER.get(info.severity or "", -1) \
                    and a.kind != "kev":
                info.severity = a.severity
            for p in a.products:
                if p not in info.products:
                    info.products.append(p)
        if r["featured"] and a.kind in PAGE_KINDS:
            r["path"] = news_path(a)
            pages.append(r)

    # Only CVEs that were alerted somewhere (or mentioned in alerted news) get their own page;
    # digest-only CVEs appear in the daily roundups, linking to NVD.
    cve_pages = {c: i for c, i in cves.items()
                 if i.alerted or any(n["featured"] for n in i.news)}
    for r in rows:
        a = r["alert"]
        if "path" not in r:
            r["path"] = next((cve_path(c) for c in a.cves if c in cve_pages), None)
        r["href"] = (root + r["path"]) if r.get("path") else a.url

    env = Environment(loader=PackageLoader("vuln_alert", "templates"),
                      autoescape=select_autoescape(["html", "xml"]), trim_blocks=True, lstrip_blocks=True)
    title = site_cfg.get("title", "Vulnerability Watch")
    g = dict(root=root, base_url=base_url, site_title=title,
             site_description=site_cfg.get("description",
                                           "New CVEs, actively exploited vulnerabilities and security advisories, "
                                           "collected from 40+ sources."),
             sev_class=SEV_CLASS, cve_pages=cve_pages)
    env.globals.update(g)
    env.filters["date"] = lambda d, f="%Y-%m-%d": d.strftime(f) if d else ""
    env.filters["sevc"] = lambda r: ("kev" if r["alert"].kind == "kev" else SEV_CLASS.get(r["alert"].severity or "", "none"))

    written: dict[str, str] = {}

    def write(rel: str, template: str, **ctx) -> None:
        html = env.get_template(template).render(page_path=rel, **ctx)
        p = out / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(html, encoding="utf-8")
        written[rel] = hashlib.sha256(html.encode()).hexdigest()

    alerted = [r for r in rows if r["featured"]]
    # one card per CVE page on listing pages (NVD + GHSA + KEV for the same CVE collapse into one)
    def listing(items: list[dict], limit: int) -> list[dict]:
        seen, outl = set(), []
        for r in items:
            key = r.get("path") or r["uid"]
            if key in seen:
                continue
            seen.add(key)
            outl.append(r)
            if len(outl) >= limit:
                break
        return outl

    days = sorted(by_day, reverse=True)
    write("index.html", "index.html", items=listing(alerted, 60), days=days[:14],
          kev=listing([r for r in alerted if r["alert"].kind == "kev"], 8))
    write("kev.html", "list.html", heading="Actively exploited (CISA KEV)",
          intro="Vulnerabilities CISA has confirmed are being exploited in the wild.",
          items=listing([r for r in rows if r["alert"].kind == "kev"], 500))
    write("critical.html", "list.html", heading="Critical & high severity",
          intro="CVEs and advisories rated HIGH or CRITICAL.",
          items=listing([r for r in alerted if r["alert"].kind in ("cve", "advisory")
                         and r["alert"].severity in ("CRITICAL", "HIGH")], 500))
    write("news.html", "list.html", heading="Security news & advisories",
          intro="Vulnerability news, vendor advisories, exploits and research.",
          items=listing([r for r in alerted if r["alert"].kind in PAGE_KINDS], 500))
    write("archive.html", "archive.html", days=[(d, len(by_day[d])) for d in days])
    for d in days:
        groups = [
            ("Actively exploited", [r for r in by_day[d] if r["alert"].kind == "kev"]),
            ("Critical", [r for r in by_day[d] if r["alert"].kind in ("cve", "advisory") and r["alert"].severity == "CRITICAL"]),
            ("High", [r for r in by_day[d] if r["alert"].kind in ("cve", "advisory") and r["alert"].severity == "HIGH"]),
            ("News, advisories & exploits", [r for r in by_day[d] if r["alert"].kind in PAGE_KINDS]),
            ("Other new CVEs", [r for r in by_day[d] if r["alert"].kind in ("cve", "advisory")
                                and r["alert"].severity not in ("CRITICAL", "HIGH")]),
        ]
        write(f"day/{d}.html", "day.html", day=d, groups=[(n, listing(g_, 2000)) for n, g_ in groups if g_],
              total=len(by_day[d]))
    for c, info in cve_pages.items():
        info.items.sort(key=lambda r: r["when"] or datetime.min.replace(tzinfo=timezone.utc))
        write(cve_path(c), "cve.html", info=info)
    for r in pages:
        related = [cve_pages[c] for c in r["alert"].cves if c in cve_pages]
        write(r["path"], "item.html", r=r, a=r["alert"], related=related)
    write("search.html", "search.html")
    write("404.html", "404.html")

    # machine-readable files
    feed_items = listing(alerted, 50)
    (out / "feed.xml").write_text(env.get_template("feed.xml").render(
        items=feed_items, updated=(feed_items[0]["when"] if feed_items else datetime.now(timezone.utc))),
        encoding="utf-8")
    search = [{"t": r["alert"].title[:200], "u": r["href"], "s": r["alert"].severity or "",
               "k": r["alert"].kind, "d": r["day"], "c": r["alert"].cves[:5], "src": r["alert"].source}
              for r in listing(rows, 8000)]
    (out / "search.json").write_text(json.dumps(search, separators=(",", ":")), encoding="utf-8")
    urls = [f"{base_url}/{p}" for p in sorted(written) if p != "404.html"]
    (out / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "".join(f"<url><loc>{u}</loc></url>\n" for u in urls) + "</urlset>\n", encoding="utf-8")
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {base_url}/sitemap.xml\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    assets = Path(__file__).parent / "templates" / "assets"
    shutil.copytree(assets, out / "assets")

    digest = hashlib.sha256()
    for f in sorted(p for p in out.rglob("*") if p.is_file()):
        digest.update(str(f.relative_to(out)).encode())
        digest.update(f.read_bytes())
    site_hash = digest.hexdigest()
    (out / "build.json").write_text(json.dumps({"hash": site_hash, "pages": len(written),
                                                "items": len(rows)}), encoding="utf-8")

    # record blog posts: every alerted item now reachable at a page URL
    new_posts = 0
    if record:
        done = store.posted_ids("blog")
        for r in rows:
            if not r["featured"] or not r.get("path") or r["id"] in done:
                continue
            store.record_posts([r["uid"]], "blog", "page", [(f"{base_url}/{r['path']}", None)])
            new_posts += 1
        store.set_meta("site_hash", site_hash)
        store.commit()
    log.info("site: %d pages, %d CVE pages, %d news pages, %d new blog posts -> %s",
             len(written), len(cve_pages), len(pages), new_posts, out)
    return {"hash": site_hash, "pages": len(written), "new_blog_posts": new_posts}
