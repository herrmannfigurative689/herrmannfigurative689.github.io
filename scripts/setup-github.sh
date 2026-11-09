#!/usr/bin/env bash
# One-time GitHub setup for vuln-alert. Run it on YOUR computer, from the repository folder:
#
#   gh auth login            # once, if you haven't used the GitHub CLI before
#   bash scripts/setup-github.sh
#
# It asks for each value (secrets are typed hidden and go straight to GitHub, encrypted), then
# enables GitHub Pages and can start the first run. Re-run any time to change a value; press
# Enter to keep a value that's already set.
set -euo pipefail

command -v gh >/dev/null || { echo "Install the GitHub CLI first: https://cli.github.com"; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "Run 'gh auth login' first."; exit 1; }

REPO="${REPO:-$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null || true)}"
[ -n "$REPO" ] || read -rp "Repository (owner/name): " REPO
echo "Configuring $REPO"

existing_secrets=$(gh secret list -R "$REPO" --json name -q '.[].name' 2>/dev/null || true)
existing_vars=$(gh variable list -R "$REPO" --json name -q '.[].name' 2>/dev/null || true)
has() { grep -qx "$1" <<<"$2"; }

ask_secret() {  # name, required(yes/no), help
  local name=$1 required=$2 help=$3 value state=""
  has "$name" "$existing_secrets" && state=" [already set — Enter keeps it]"
  echo
  echo "$name — $help$state"
  while true; do
    read -rsp "  value (hidden): " value; echo
    if [ -z "$value" ]; then
      if [ -n "$state" ] || [ "$required" = no ]; then echo "  skipped"; return; fi
      echo "  required"; continue
    fi
    printf '%s' "$value" | gh secret set "$name" -R "$REPO" >/dev/null && echo "  saved"
    return
  done
}

echo
echo "── Telegram (required) ─────────────────────────────────────────────"
ask_secret TELEGRAM_BOT_TOKEN yes "from @BotFather, looks like 123456789:AA…"
ask_secret TELEGRAM_CHAT_ID   yes "channel/group id like -100…, or several comma-separated (python -m vuln_alert --get-chat-id)"
ask_secret TELEGRAM_THREAD_ID no  "optional: forum topic id inside a group"

echo
echo "── MySQL (leave MYSQL_HOST empty to use the built-in SQLite instead) ──"
ask_secret MYSQL_HOST no "server hostname or IP, reachable from the internet (Remote MySQL: allow %)"
if has MYSQL_HOST "$(gh secret list -R "$REPO" --json name -q '.[].name')"; then
  ask_secret MYSQL_PORT     no  "optional, default 3306"
  ask_secret MYSQL_USER     yes "the dedicated user (see README: MySQL setup)"
  ask_secret MYSQL_PASSWORD yes "that user's password"
  ask_secret MYSQL_DATABASE yes "database name, e.g. vulnalert"
  cur=$(gh variable get MYSQL_SSL -R "$REPO" 2>/dev/null || echo on)
  echo
  read -rp "MYSQL_SSL — on (encrypted, default) / verify (encrypted + cert check) / off [$cur]: " ssl
  ssl=${ssl:-$cur}
  case "$ssl" in on|verify|off) gh variable set MYSQL_SSL -R "$REPO" --body "$ssl" >/dev/null && echo "  saved";;
    *) echo "  invalid, keeping $cur";; esac
fi

echo
echo "── Optional API keys ────────────────────────────────────────────────"
ask_secret NVD_API_KEY    no "free, raises NVD rate limit: https://nvd.nist.gov/developers/request-an-api-key"
ask_secret X_BEARER_TOKEN no "X API (pay-per-use) — also set enabled: true for the x source in config.yaml"

echo
echo "── GitHub Pages ─────────────────────────────────────────────────────"
if gh api "repos/$REPO/pages" >/dev/null 2>&1; then
  gh api -X PUT "repos/$REPO/pages" -f build_type=workflow >/dev/null && echo "Pages: source set to GitHub Actions"
else
  gh api -X POST "repos/$REPO/pages" -f build_type=workflow >/dev/null \
    && echo "Pages: enabled (source: GitHub Actions)" \
    || echo "Pages: could not enable automatically — Settings → Pages → Source: GitHub Actions (public repo or paid plan needed)"
fi

echo
read -rp "Start the first run now? [Y/n] " go
if [ "${go:-Y}" != "n" ] && [ "${go:-Y}" != "N" ]; then
  gh workflow run vuln-alert.yml -R "$REPO" && echo "Started — watch it with: gh run watch -R $REPO"
fi
echo
echo "Done. Secrets now set:"; gh secret list -R "$REPO"
