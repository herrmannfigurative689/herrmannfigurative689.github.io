"""Fetchers for each vulnerability/news source. Each returns a list[Alert]."""
from __future__ import annotations

import html
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Optional

import requests

try:  # defusedxml is preferred for untrusted XML; stdlib expat>=2.4.1 is a safe fallback
    from defusedxml import ElementTree as ET  # type: ignore
except ImportError:  # pragma: no cover
    import xml.etree.ElementTree as ET  # noqa: N817

from . import __version__
from .models import Alert, extract_cves, severity_from_score

log = logging.getLogger(__name__)

USER_AGENT = f"vuln-alert/{__version__} (+https://github.com/; security feed monitor)"
TIMEOUT = 30
MAX_SUMMARY = 600


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    return s


def _get(session: requests.Session, url: str, *, retries: int = 3, **kw) -> requests.Response:
    """GET with simple retry/backoff on network errors, 429 and 5xx."""
    last_exc: Optional[Exception] = None
    for attempt in range(retries):
        try:
            r = session.get(url, timeout=TIMEOUT, **kw)
            if r.status_code == 429 or r.status_code >= 500:
                wait = int(r.headers.get("Retry-After", "0") or 0) or (6 * (attempt + 1))
                log.warning("%s -> HTTP %s, retrying in %ss", url, r.status_code, wait)
                time.sleep(min(wait, 60))
                continue
            r.raise_for_status()
            return r
        except requests.RequestException as e:
            last_exc = e
            time.sleep(2 ** attempt)
    if last_exc:
        raise last_exc
    raise RuntimeError(f"{url}: giving up after {retries} attempts")


def _clean(text: str, limit: int = MAX_SUMMARY) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    value = value.strip()
    try:
        dt = parsedate_to_datetime(value)  # RFC 822 (RSS)
    except (TypeError, ValueError):
        try:
            # ISO 8601 (Atom/JSON). Normalise "Z", space separator and odd fraction lengths
            # (py3.10 fromisoformat only accepts 3 or 6 fractional digits).
            v = value.replace("Z", "+00:00").replace(" ", "T", 1)
            v = re.sub(r"\.\d+", "", v, count=1)
            dt = datetime.fromisoformat(v)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# --------------------------------------------------------------------------- NVD
def _nvd_score(metrics: dict[str, Any]) -> Optional[float]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = [e for e in entries if e.get("type") == "Primary"] or entries
        try:
            return float(primary[0]["cvssData"]["baseScore"])
        except (KeyError, TypeError, ValueError):
            continue
    return None


def fetch_nvd(cfg: dict, lookback: timedelta, secrets: dict) -> list[Alert]:
    s = _session()
    if secrets.get("nvd_api_key"):
        s.headers["apiKey"] = secrets["nvd_api_key"]
    end = datetime.now(timezone.utc)
    start = end - lookback
    fmt = "%Y-%m-%dT%H:%M:%S.000+00:00"
    params = {
        "pubStartDate": start.strftime(fmt),
        "pubEndDate": end.strftime(fmt),
        "resultsPerPage": 2000,
        "startIndex": 0,
    }
    # NVD rate limit: 5 req / 30 s without key, 50 with key
    pause = 0.7 if secrets.get("nvd_api_key") else 6.5
    alerts: list[Alert] = []
    while True:
        data = _get(s, "https://services.nvd.nist.gov/rest/json/cves/2.0", params=params).json()
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            if cve.get("vulnStatus") == "Rejected":
                continue
            cid = cve.get("id", "")
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            score = _nvd_score(cve.get("metrics", {}))
            products = []
            for aff in cve.get("affected", []) or []:
                for ad in aff.get("affectedData", []) or []:
                    p = " ".join(x for x in (ad.get("vendor"), ad.get("product")) if x and x != "n/a")
                    if p and p not in products:
                        products.append(p)
            tags = []
            if cve.get("cisaExploitAdd"):
                tags.append("KEV")
            alerts.append(Alert(
                uid=f"nvd:{cid}",
                source="NVD",
                kind="cve",
                title=f"{cid} — {products[0]}" if products else cid,
                url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                summary=_clean(desc),
                published=_parse_dt(cve.get("published")),
                score=score,
                severity=severity_from_score(score),
                cves=[cid],
                products=products[:5],
                tags=tags,
            ))
        total = data.get("totalResults", 0)
        params["startIndex"] += data.get("resultsPerPage", 0) or 2000
        if params["startIndex"] >= total:
            break
        time.sleep(pause)
    return alerts


# ------------------------------------------------------------------- CISA KEV
def fetch_cisa_kev(cfg: dict, lookback: timedelta, secrets: dict) -> list[Alert]:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    data = _get(_session(), url).json()
    cutoff = (datetime.now(timezone.utc) - lookback).date()
    alerts = []
    for v in data.get("vulnerabilities", []):
        try:
            added = datetime.strptime(v["dateAdded"], "%Y-%m-%d").date()
        except (KeyError, ValueError):
            continue
        if added < cutoff:
            continue
        cid = v.get("cveID", "")
        tags = ["KEV", "Exploited in the wild"]
        if (v.get("knownRansomwareCampaignUse") or "").lower() == "known":
            tags.append("Ransomware")
        summary = _clean(v.get("shortDescription", ""))
        if v.get("dueDate"):
            summary += f" (Federal remediation due {v['dueDate']})"
        alerts.append(Alert(
            uid=f"kev:{cid}",
            source="CISA KEV",
            kind="kev",
            title=f"{cid} — {v.get('vulnerabilityName', '')}".strip(" —"),
            url=f"https://nvd.nist.gov/vuln/detail/{cid}",
            summary=summary,
            published=datetime(added.year, added.month, added.day, tzinfo=timezone.utc),
            severity="CRITICAL",  # actively exploited => treat as critical
            cves=[cid],
            products=[f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()],
            tags=tags,
        ))
    return alerts


# ------------------------------------------------- GitHub Security Advisories
GHSA_SEV = {"low": "LOW", "moderate": "MEDIUM", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}


def fetch_github(cfg: dict, lookback: timedelta, secrets: dict) -> list[Alert]:
    s = _session()
    s.headers["Accept"] = "application/vnd.github+json"
    if secrets.get("github_token"):
        s.headers["Authorization"] = f"Bearer {secrets['github_token']}"
    cutoff = datetime.now(timezone.utc) - lookback
    params: dict[str, Any] = {"type": "reviewed", "sort": "published", "direction": "desc", "per_page": 100}
    if cfg.get("ecosystems"):
        params["ecosystem"] = ",".join(cfg["ecosystems"])
    url: Optional[str] = "https://api.github.com/advisories"
    alerts: list[Alert] = []
    for _ in range(int(cfg.get("max_pages", 5))):
        if not url:
            break
        r = _get(s, url, params=params)
        params = {}  # next-link already carries the query
        page = r.json()
        stop = False
        for a in page:
            pub = _parse_dt(a.get("published_at"))
            if pub and pub < cutoff:
                stop = True
                break
            if a.get("withdrawn_at"):
                continue
            cvss = (a.get("cvss_severities") or {})
            score = None
            for k in ("cvss_v4", "cvss_v3"):
                sc = (cvss.get(k) or {}).get("score")
                if sc:
                    score = float(sc)
                    break
            if score is None and (a.get("cvss") or {}).get("score"):
                score = float(a["cvss"]["score"])
            pkgs = []
            for v in a.get("vulnerabilities") or []:
                p = v.get("package") or {}
                if p.get("name"):
                    pkgs.append(f"{p.get('ecosystem', '')}:{p['name']}")
            cves = [a["cve_id"]] if a.get("cve_id") else []
            alerts.append(Alert(
                uid=f"ghsa:{a['ghsa_id']}",
                source="GitHub Advisory",
                kind="advisory",
                title=f"{a['ghsa_id']}{' / ' + cves[0] if cves else ''} — {a.get('summary', '')}",
                url=a.get("html_url", ""),
                summary=_clean(a.get("description", ""), 400),
                published=pub,
                score=score,
                severity=GHSA_SEV.get((a.get("severity") or "").lower()) or severity_from_score(score),
                cves=cves,
                products=pkgs[:5],
            ))
        if stop:
            break
        url = r.links.get("next", {}).get("url")
    return alerts


# --------------------------------------------------------------- RSS / Atom
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child_text(el, *names: str) -> str:
    """First non-empty child text whose local tag name matches, ignoring XML namespaces."""
    for n in names:
        for c in el:
            if _local(c.tag) == n and (c.text or "").strip():
                return c.text.strip()
    return ""


def parse_feed(content: bytes) -> list[dict]:
    """Parse RSS 2.0, RSS 1.0 (RDF) and Atom into a list of plain dicts."""
    root = ET.fromstring(content)
    entries = []
    if _local(root.tag) == "feed":  # Atom
        for e in root:
            if _local(e.tag) != "entry":
                continue
            link = ""
            for l in e:
                if _local(l.tag) == "link" and l.get("rel", "alternate") == "alternate":
                    link = l.get("href", "")
                    break
            entries.append({
                "id": _child_text(e, "id") or link,
                "title": _child_text(e, "title"),
                "link": link,
                "summary": _child_text(e, "summary", "content"),
                "published": _child_text(e, "published", "updated"),
            })
    else:  # RSS 2.0 / RDF
        for it in root.iter():
            if _local(it.tag) != "item":
                continue
            link = _child_text(it, "link") or it.get("{http://www.w3.org/1999/02/22-rdf-syntax-ns#}about", "")
            entries.append({
                "id": _child_text(it, "guid") or link,
                "title": _child_text(it, "title"),
                "link": link,
                "summary": _child_text(it, "description", "encoded"),
                "published": _child_text(it, "pubDate", "date", "published", "updated"),
            })
    return entries


def fetch_rss(cfg: dict, lookback: timedelta, secrets: dict) -> list[Alert]:
    name, url = cfg["name"], cfg["url"]
    r = _get(_session(), url)
    cutoff = datetime.now(timezone.utc) - lookback
    alerts = []
    for e in parse_feed(r.content):
        pub = _parse_dt(e["published"])
        if pub and pub < cutoff:
            continue
        title = _clean(e["title"], 300)
        summary = _clean(e["summary"])
        cves = extract_cves(title, summary)
        alerts.append(Alert(
            uid=f"rss:{name}:{e['id'] or e['link'] or title}",
            source=name,
            kind=cfg.get("kind", "news"),
            title=title,
            url=e["link"],
            summary=summary,
            published=pub,
            cves=cves,
            tags=list(cfg.get("tags", [])),
        ))
    return alerts


# ------------------------------------------------------------- X (Twitter)
def fetch_x(cfg: dict, lookback: timedelta, secrets: dict) -> list[Alert]:
    """X API v2 recent search. Requires an X API bearer token on a tier that includes search."""
    token = secrets.get("x_bearer_token")
    if not token:
        raise RuntimeError("X source enabled but X_BEARER_TOKEN is not set")
    s = _session()
    s.headers["Authorization"] = f"Bearer {token}"
    # recent search only goes back 7 days; start_time must be >= 10s in the past
    start = max(datetime.now(timezone.utc) - lookback, datetime.now(timezone.utc) - timedelta(days=6, hours=23))
    queries = list(cfg.get("queries") or [])
    accounts = cfg.get("accounts") or []
    if accounts:
        terms = cfg.get("account_terms") or "(CVE OR vulnerability OR exploit OR 0day OR zero-day OR RCE)"
        # chunk accounts so each query stays under X's 512-char limit
        chunk: list[str] = []
        for acc in accounts:
            chunk.append(f"from:{acc.lstrip('@')}")
            if len(" OR ".join(chunk)) > 380:
                queries.append(f"({' OR '.join(chunk)}) {terms} -is:retweet")
                chunk = []
        if chunk:
            queries.append(f"({' OR '.join(chunk)}) {terms} -is:retweet")
    alerts: list[Alert] = []
    for q in queries:
        params = {
            "query": q,
            "start_time": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "max_results": int(cfg.get("max_results", 50)),
            "tweet.fields": "created_at,author_id,public_metrics",
            "expansions": "author_id",
            "user.fields": "username",
        }
        data = _get(s, "https://api.x.com/2/tweets/search/recent", params=params).json()
        users = {u["id"]: u["username"] for u in data.get("includes", {}).get("users", [])}
        min_likes = int(cfg.get("min_likes", 0))
        for t in data.get("data", []) or []:
            if (t.get("public_metrics") or {}).get("like_count", 0) < min_likes:
                continue
            user = users.get(t.get("author_id"), "i")
            text = _clean(t.get("text", ""), 500)
            alerts.append(Alert(
                uid=f"x:{t['id']}",
                source=f"X @{user}",
                kind="social",
                title=text[:140],
                url=f"https://x.com/{user}/status/{t['id']}",
                summary=text,
                published=_parse_dt(t.get("created_at")),
                cves=extract_cves(text),
            ))
    return alerts


FETCHERS: dict[str, Callable[[dict, timedelta, dict], list[Alert]]] = {
    "nvd": fetch_nvd,
    "cisa_kev": fetch_cisa_kev,
    "github": fetch_github,
    "rss": fetch_rss,
    "x": fetch_x,
}
