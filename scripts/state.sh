#!/usr/bin/env bash
# Persist data/state.db between GitHub Actions runs on an orphan `state` branch.
# The branch is force-pushed as a single commit each time, so the repo doesn't grow with history.
set -euo pipefail
DB=data/state.db
BRANCH=state
mkdir -p data

case "${1:-}" in
  restore)
    set +e; git ls-remote --exit-code --heads origin "$BRANCH" >/dev/null; rc=$?; set -e
    if [ $rc -eq 2 ]; then echo "No $BRANCH branch yet — starting with a fresh database"; touch data/.fresh; exit 0; fi
    if [ $rc -ne 0 ]; then echo "::error::cannot query origin ($rc); refusing to continue so the archive isn't overwritten"; exit 1; fi
    git fetch --depth=1 origin "$BRANCH"
    git show FETCH_HEAD:state.db.gz | gunzip > "$DB"
    python3 -c "import sqlite3,sys; c=sqlite3.connect('$DB'); r=c.execute('pragma integrity_check').fetchone()[0]; sys.exit(r!='ok')"
    echo "Restored $(du -h "$DB" | cut -f1) database"
    ;;
  save)
    [ -f "$DB" ] || { echo "no database to save"; exit 0; }
    tmp=$(mktemp -d)
    # consistent snapshot even if a WAL file is present
    python3 -c "import sqlite3; s=sqlite3.connect('$DB'); d=sqlite3.connect('$tmp/state.db'); s.backup(d); d.close()"
    gzip -9 "$tmp/state.db"
    python3 -m vuln_alert --stats -c config.yaml > "$tmp/STATS.txt" 2>/dev/null || true
    # Build a parentless commit with plumbing (uses the checkout's existing credentials, no worktree switch)
    export GIT_INDEX_FILE="$tmp/index"
    export GIT_AUTHOR_NAME="vuln-alert[bot]" GIT_AUTHOR_EMAIL="vuln-alert@users.noreply.github.com"
    export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
    for f in state.db.gz STATS.txt; do
      git update-index --add --cacheinfo "100644,$(git hash-object -w "$tmp/$f"),$f"
    done
    commit=$(git commit-tree "$(git write-tree)" -m "state $(date -u +%FT%TZ)")
    git push -qf origin "$commit:refs/heads/$BRANCH"
    echo "Saved database to $BRANCH ($(du -h "$tmp/state.db.gz" | cut -f1) compressed)"
    ;;
  *) echo "usage: $0 restore|save"; exit 2 ;;
esac
