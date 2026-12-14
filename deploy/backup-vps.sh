#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
NODE="${TASKSVIEWER_NODE:-/usr/bin/node}"
SOURCE=/var/lib/tasksviewer/tasksviewer.sqlite
DEST=/var/backups/tasksviewer
RUNTIME=/usr/local/lib/tasksviewer
[[ -f "$SOURCE" ]] || { echo "SQLite database not found"; exit 1; }
install -d -m 0700 -o root -g root "$DEST"
# Reserve at least 1 GiB for other services on the small VPS.
size="$(stat -c %s "$SOURCE")"
wal=0
if [[ -f "$SOURCE-wal" ]]; then wal="$(stat -c %s "$SOURCE-wal" 2>/dev/null || echo 0)"; fi
avail="$(df -B1 --output=avail "$DEST" | tail -n 1 | tr -d '[:space:]')"
[[ "$avail" =~ ^[0-9]+$ && "$size" =~ ^[0-9]+$ && "$wal" =~ ^[0-9]+$ ]] || { echo "Cannot determine available disk space"; exit 1; }
(( avail >= 1073741824 + 2 * (size + wal) )) || { echo "Backup skipped: insufficient free space; copy backups off VPS"; exit 1; }
TMP="$(mktemp -d "$DEST/.work.XXXXXX")"
trap 'rm -f "$TMP/backup.sqlite" "$TMP/backup.sqlite-wal" "$TMP/backup.sqlite-shm"; rmdir "$TMP"' EXIT
"$NODE" "$RUNTIME/workspace.cjs" --backup "$SOURCE" "$TMP/backup.sqlite"
OUT="$DEST/tasksviewer-$(date -u +%Y%m%dT%H%M%SZ)-${TMP##*.}.sqlite"
mv "$TMP/backup.sqlite" "$OUT"
chmod 600 "$OUT"
# Rotate only after a new consistent backup has been created and verified.
find "$DEST" -maxdepth 1 -type f -name 'tasksviewer-*.sqlite' -mtime +14 -delete
echo "Verified backup: $OUT"
