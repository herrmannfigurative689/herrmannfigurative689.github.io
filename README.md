# vuln-alert

Watches **46 vulnerability sources** (CVE databases, CISA KEV, vendor PSIRTs, exploit DBs, security
news, research labs and optionally X/Twitter) and posts **new** items to Telegram. Every item fetched
and every message posted is recorded in a SQLite database.

Runs either as a **GitHub Actions workflow** (no server needed) or as a long-running process.

## What you get in Telegram

| Item | How it's posted |
|---|---|
| CISA KEV (actively exploited) | 🚨 always a full alert |
| CVE / advisory ≥ `min_severity` (default HIGH) | 🔴/🟠 full alert, with score, products, summary |
| CVE matching your `watchlist` | full alert, flagged 🎯, at any severity |
| Lower-severity / unscored CVEs | bundled into a compact 📋 digest (so nothing is missed) |
| Vendor advisories, exploits, disclosure lists | full alert |
| Security news | full alert if it's about a vulnerability (`news_keywords` or a CVE ID) |

The same CVE showing up in NVD *and* GitHub *and* a news article is only alerted once as a CVE.
News articles about it still come through. More than `max_alerts_per_run` alerts in one run are
added to the digest, so Telegram doesn't rate-limit the bot.

## Sources

Run `python -m vuln_alert --list-sources` for the full list. Edit `config.yaml` to add or disable any.

- **Databases:** NIST NVD, CISA KEV, GitHub Advisory DB, ZDI (published + upcoming), CERT/CC, CERT-EU, NCSC UK
- **Exploits / lists:** Exploit-DB, Full Disclosure, oss-security
- **Vendors / distros:** Microsoft MSRC, Cisco, Fortinet, Palo Alto, Chrome Releases, Ubuntu USN, Debian DSA, Wordfence
- **News:** The Hacker News, BleepingComputer, SecurityWeek, Help Net Security, Dark Reading, The Record,
  Security Affairs, Cybersecurity News, GBHackers, The Cyber Express, Infosecurity Magazine, Hackread,
  The Register, CyberScoop, Krebs, SANS ISC
- **Research:** Project Zero, Talos, Unit 42, watchTowr, Horizon3.ai, Check Point Research, SentinelLabs,
  Qualys, Tenable, Snyk, GitHub Security Lab
- **X (Twitter):** disabled by default. The X API is pay-per-use (each post read is billed), so
  the source has a daily read cap (`max_reads_per_day`, default 100 ≈ $15/month). To turn it on, set
  `enabled: true` and `X_BEARER_TOKEN`.

Adding any RSS/Atom feed is one line:
```yaml
  - {type: rss, name: "My Feed", url: "https://example.com/feed.xml"}   # kind: news|vendor|exploit|advisory
```

## 1. Create the Telegram bot

1. In Telegram, message **@BotFather** → `/newbot` → copy the **token**.
2. Add the bot to your channel or group (as an admin for a channel), or just send it a message.
3. Get the chat ID: `TELEGRAM_BOT_TOKEN=... python -m vuln_alert --get-chat-id`
   (channel IDs look like `-100…`). Several chats: comma-separate them.

## 2a. Run on GitHub Actions (recommended)

1. Push this folder to a GitHub repository.
2. **Settings → Secrets and variables → Actions → New repository secret**:
   - `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` (required)
   - `NVD_API_KEY` (optional, free: <https://nvd.nist.gov/developers/request-an-api-key>)
   - `TELEGRAM_THREAD_ID` (optional, forum topic), `X_BEARER_TOKEN` (optional)
3. **Actions → vuln-alert → Run workflow** once. The first run silently indexes what already
   exists and posts a "started" message. From then on, only new items are posted.
   (Tick *backfill* to post the last few days on that first run instead.)

The workflow `.github/workflows/vuln-alert.yml` runs every 15 minutes. Between runs, the database
is stored gzipped on an orphan branch called **`state`** (force-pushed as a single commit, so the
repo doesn't grow). `state` also contains `STATS.txt` so you can see the counts at a glance.

Notes:
- **Private repos:** `*/15` uses about 2,900 Actions minutes/month; the free plan has 2,000.
  Use `*/30` there. Public repos are free.
- GitHub disables scheduled workflows in **public** repos after 60 days with no repository
  activity. Re-enable the workflow in the Actions tab, or push a commit now and then.
- Scheduled runs can start a few minutes late. Nothing is missed, because every source is read
  with a 1–7 day lookback window and de-duplicated against the database.

## 2b. Run on your own machine/server

```bash
pip install -r requirements.txt
cp .env.example .env            # fill in TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID
python -m vuln_alert --test-telegram
python -m vuln_alert            # loops every interval_minutes (default 15)
# or from cron:  */15 * * * *  cd /path/vuln-alert && python3 -m vuln_alert --once
```

## The database (`data/state.db`)

| Table | Contents |
|---|---|
| `items` | Every item ever fetched: source, kind, title, url, summary, severity, score, CVEs, products, tags, published time, and **status** = `alerted` · `digest` · `dropped` (filtered) · `seeded` (existed at first run) · `pending` (to be sent; retried if delivery failed) |
| `posts` | Every Telegram post: item uid, channel, chat ID, Telegram `message_id`, `alert`/`digest`, time |
| `cves` | CVE IDs already alerted (cross-source de-dup) |
| `source_state` | Per-source polling state: ETag/Last-Modified, X cursor and daily read count, last success, failures, next retry |

```bash
python -m vuln_alert --stats          # counts by status/kind, posts in the last 24h, top sources
python -m vuln_alert --recent 20      # latest posted items
sqlite3 data/state.db "SELECT title, url FROM items WHERE kind='news' AND status='alerted' ORDER BY published DESC LIMIT 10"
```
On GitHub, download it with `git fetch origin state && git show FETCH_HEAD:state.db.gz | gunzip > state.db`.

Posted items are kept forever. Filtered-out and seeded items are deleted after `prune_filtered_days`
(default 30). Keep that value larger than the longest source lookback (7 days for KEV).

## API keys & rate limits

The bot is built to stay well inside every source's limits:

| Source | Key? | Limit | What the bot does |
|---|---|---|---|
| **CISA KEV** | **None exists.** The catalog is a free public download (CISA only offers optional email updates via GovDelivery) | — | Conditional request: an unchanged 1.8 MB catalog costs a 304 with no body |
| **NVD** | Optional, free (`NVD_API_KEY`) | 5 requests / 30 s without a key, 50 with one | Polls every **2 h**, as NVD's best practices recommend. A 48 h window is one request; 6 s pause between pages |
| **GitHub Advisories** | Uses `GITHUB_TOKEN` automatically in Actions | 60/h unauthenticated · 1,000/h per repo with `GITHUB_TOKEN` | 1–5 requests per run. Conditional requests (a 304 doesn't count against the quota); stops paging when the quota runs low |
| **RSS/Atom feeds** | — | Unpublished, be polite | Conditional requests (31 of 43 feeds support them). Slow research blogs polled hourly |
| **X API** | `X_BEARER_TOKEN` | Pay-per-use per post read; 300–450 searches / 15 min | Hourly, `since_id` (only new posts), `max_reads_per_day` spend cap |
| **Telegram** | Bot token | 1 msg/s per chat, **20 msgs/min per group/channel** | 3.1 s between messages to groups/channels, 1.05 s to private chats; obeys `retry_after` on 429 |

Every source can be tuned with `min_interval_minutes` and `lookback_hours`.

**Errors and backoff:** a failing source is retried after 15 min, then 30, 60, … up to every 6 h.
A `Retry-After` header is always respected. After 6 consecutive failures you get a ⚠️ message in
Telegram, and a ✅ message when the source recovers. Lookback windows (24 h – 7 d) are longer than the
maximum backoff, so a source outage delays alerts but doesn't lose them.
`python -m vuln_alert --health` shows each source's last success, failure count and 304 count.

## Tuning (`config.yaml`)

```yaml
filters:
  min_severity: HIGH        # CRITICAL to get fewer alerts, MEDIUM to get more
  watchlist: [fortinet, cisco, "palo alto", ivanti, citrix, wordpress, exchange, openssl]
  watchlist_only: false     # true = CVEs only if they match the watchlist (KEV/news still come)
  exclude: []               # suppress anything containing these words
```

## Development

```bash
pip install pytest && python -m pytest -q
python -m vuln_alert --dry-run --once --backfill | less   # print what would be sent, save nothing
```
