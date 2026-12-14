#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
NODE="${TASKSVIEWER_NODE:-/usr/bin/node}"
SOURCE=/var/lib/tasksviewer/tasksviewer.sqlite
DEST=/var/backups/tasksviewer
RUNTIME=/usr/local/lib/tasksviewer
[[ -f "$SOURCE" ]] || { echo "SQLite database not found"; exit 1; }
install -d -m 0700 -o root -g root "$DEST"
TMP="$(mktemp -d "$DEST/.work.XXXXXX")"
trap 'rm -f "$TMP/backup.sqlite" "$TMP/backup.sqlite-wal" "$TMP/backup.sqlite-shm"; rmdir "$TMP"' EXIT
"$NODE" "$RUNTIME/workspace.cjs" --backup "$SOURCE" "$TMP/backup.sqlite"
OUT="$DEST/tasksviewer-$(date -u +%Y%m%dT%H%M%SZ)-${TMP##*.}.sqlite"
mv "$TMP/backup.sqlite" "$OUT"
chmod 600 "$OUT"
# Rotate only after a new consistent backup has been created and verified.
find "$DEST" -maxdepth 1 -type f -name 'tasksviewer-*.sqlite' -mtime +14 -delete
echo "Verified backup: $OUT"
