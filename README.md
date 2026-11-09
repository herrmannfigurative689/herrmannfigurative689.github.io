# vuln-alert

Watches **54 vulnerability sources** (CVE databases, CISA KEV, vendor PSIRTs, exploit DBs, security
news, research labs and optionally X/Twitter). It posts **new** items to Telegram and publishes them
to a **blog on GitHub Pages**. Every item fetched and every post made is recorded in **MySQL**
(or SQLite if no MySQL is configured).

One GitHub Actions pipeline does it all, every 15 minutes:

```
46 sources ──► filter / de-dup ──► MySQL ──► Telegram alerts (with "Blog →" links)
                                      └────► static blog ──► GitHub Pages (only when changed)
```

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
- **Vendors / distros:** Microsoft MSRC, Cisco, Fortinet, Palo Alto, Chrome Releases, Ubuntu USN, Debian DSA, Wordfence, AWS Security Bulletins, Rapid7 Emergent Threats
- **News:** The Hacker News, BleepingComputer, SecurityWeek, Help Net Security, Dark Reading, The Record,
  Security Affairs, Cybersecurity News, GBHackers, The Cyber Express, Infosecurity Magazine, Hackread,
  The Register, CyberScoop, Krebs, SANS ISC
- **Research:** Project Zero, Talos, Unit 42, watchTowr, Horizon3.ai, Check Point Research, SentinelLabs,
  Qualys, Tenable, Snyk, GitHub Security Lab, Aikido, Wiz, Socket, Sysdig, Rescana, Red Hat Security Blog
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

1. Push this folder to a **public** GitHub repository. (Pages on a private repo needs a paid
   GitHub plan.)
2. **Settings → Pages → Build and deployment → Source: GitHub Actions.**
3. **Add the secrets.** The easiest way is to run the setup script on your own computer. It asks for
   each value (typed hidden), stores it encrypted in GitHub, enables Pages and starts the first run:
   ```bash
   gh auth login                    # GitHub CLI, once: https://cli.github.com
   bash scripts/setup-github.sh     # from the cloned repository folder
   ```
   Or edit them by hand in **Settings → Secrets and variables → Actions**. Any secret whose value is
   still the placeholder `CHANGE_ME` counts as "not set" (the pipeline skips quietly until the
   Telegram ones are filled in; MySQL is used only once `MYSQL_HOST` has a real value):

   | Secret | |
   |---|---|
   | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | required |
   | `MYSQL_HOST`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE` | MySQL database (recommended). `MYSQL_PORT` if not 3306 |
   | `NVD_API_KEY` | optional, free: <https://nvd.nist.gov/developers/request-an-api-key> |
   | `TELEGRAM_THREAD_ID`, `X_BEARER_TOKEN` | optional |

   Optional repository **variable** (not secret) `MYSQL_SSL`: `on` (default, encrypted),
   `verify` (encrypted + certificate check) or `off` (only if your server has no TLS).
4. **Actions → vuln-alert → Run workflow** once. The first run silently indexes what already
   exists and posts a "started" message. From then on, only new items are posted.
   (Tick *backfill* to post the last few days on that first run instead.) The blog appears at
   `https://<user>.github.io/<repo>/` after the first deploy.

The tables are created automatically on the first run.

### MySQL setup

Create an empty database and a dedicated user that can only touch that database:

```sql
CREATE DATABASE vulnalert CHARACTER SET utf8mb4;
CREATE USER 'vulnalert'@'%' IDENTIFIED BY '<long random password>';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX ON vulnalert.* TO 'vulnalert'@'%';
```

GitHub's runners connect from changing cloud IP addresses, so the database has to accept remote
connections from any IP. On cPanel-style hosting that's **Remote MySQL → add `%`**. Because of
that: use the dedicated user above with a long random password, keep `MYSQL_SSL=on` if your server
supports TLS, and never reuse the hosting account's main password. Works with MySQL 5.7+/8.x and
MariaDB 10.2+.

Without MySQL secrets, the pipeline falls back to SQLite. The database is stored gzipped on an
orphan branch called **`state`** (force-pushed as a single commit, so the repo doesn't grow).

### Hosting the website on your own server (e.g. Hostinger)

The pipeline keeps running on GitHub Actions. After each run it uploads the website to your web
host over **FTPS** (encrypted FTP). It sends only files that changed and deletes removed pages.
GitHub Pages is then no longer used.

On **Hostinger (hPanel)**:
1. **Domains → Subdomains:** create `watcher` for `digitalizingworld.com`. Note the folder it
   uses, e.g. `public_html/watcher`.
2. **Security → SSL:** make sure `watcher.digitalizingworld.com` has an SSL certificate (Hostinger
   adds a free one automatically; it can take a few minutes).
3. **Files → FTP Accounts → Create FTP account:** give it a strong password and set its directory
   to the subdomain folder from step 1. That way the account can only touch the website, nothing
   else on your hosting. Note the **FTP hostname/IP** and the **full username** that hPanel shows.
4. In GitHub, **Settings → Secrets and variables → Actions**:

   | Name | Type | Value |
   |---|---|---|
   | `DEPLOY_FTP_HOST` | secret | FTP hostname/IP from step 3 |
   | `DEPLOY_FTP_USER` | secret | full FTP username from step 3 |
   | `DEPLOY_FTP_PASSWORD` | secret | its password |
   | `DEPLOY_FTP_DIR` | secret | `/` (the account is already limited to the subdomain folder) |
   | `SITE_URL` | **variable** | `https://watcher.digitalizingworld.com` |
   | `DEPLOY_FTP_TLS` | variable | `on` (encrypted, certificate verified) |
   | `DEPLOY_FTP_TLS_NAME` | variable | **Hostinger: `hstgr.io`**. Its FTP servers present a `*.hstgr.io` certificate, so it's verified against that name instead of `ftp.yourdomain` |

5. Run the workflow. Once the site is live on your server, turn off GitHub Pages
   (**Settings → Pages → Unpublish site**).

The upload writes an `.htaccess` that forces HTTPS, adds security headers, sets the 404 page and
blocks directory listings. **MySQL on Hostinger:** create the database under **Databases → MySQL
Databases**, then **Remote MySQL** → allow "Any Host". GitHub's servers connect from changing IP
addresses. Use the MySQL hostname hPanel shows as `MYSQL_HOST`.

### The blog

Built from the database on every run (`python -m vuln_alert --build-site _site`) and deployed only
when its content hash changes:

- **CVE pages** (`/cve/CVE-….html`) combine everything known about a CVE: NVD/GitHub description,
  severity and CVSS, CISA "exploited" status, affected products, a timeline of every source that
  reported it, related news, guidance and references.
- **News pages** for each vulnerability story, advisory and exploit: an excerpt with a link to the
  original article, plus the CVEs it mentions.
- **Daily roundups** of everything collected that day, including low-severity CVEs.
- Exploited / Critical / News lists, client-side search, an Atom feed (`feed.xml`) and a sitemap.

Every page published is recorded in the `posts` table with `channel='blog'` and its URL. News
pages show short excerpts and always link to the original article.

Notes:
- **Private repos:** `*/15` with two jobs uses up to ~5,800 Actions minutes/month; the free plan
  has 2,000. Use `0 * * * *` there. Public repos are free.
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

## The database (MySQL, or `data/state.db`)

| Table | Contents |
|---|---|
| `items` | Every item ever fetched: source, kind, title, url, summary, severity, score, CVEs, products, tags, published time, and **status** = `alerted` · `digest` · `dropped` (filtered) · `seeded` (existed at first run) · `pending` (to be sent; retried if delivery failed) |
| `posts` | Every post: item, channel (`telegram` / `blog`), chat ID or page URL, Telegram `message_id`, mode (`alert`/`digest`/`page`), time |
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
python -m vuln_alert --build-site _site && python -m http.server -d _site   # preview the blog
# run the DB tests against MySQL too (drops the tables in that database!):
VA_TEST_MYSQL=host:port:user:password:database python -m pytest -q
```
