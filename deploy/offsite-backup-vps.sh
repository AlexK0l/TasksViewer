#!/usr/bin/env bash
# Explicitly configured, encrypted off-VPS transfer. Requires age and an
# existing verified SSH host key; never falls back to plaintext transfer.
set -Eeuo pipefail
umask 077
[[ "$(id -u)" == 0 ]]
: "${TASKSVIEWER_AGE_RECIPIENT:?Set the public age recipient}"
: "${TASKSVIEWER_BACKUP_TARGET:?Set SSH destination user@host:/absolute/path/}"
[[ "$TASKSVIEWER_AGE_RECIPIENT" =~ ^age1[0-9a-z]+$ ]] || { echo "Invalid age recipient"; exit 1; }
[[ "$TASKSVIEWER_BACKUP_TARGET" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:/[A-Za-z0-9/._,-]+/$ ]] || { echo "Invalid backup destination"; exit 1; }
command -v age >/dev/null
command -v scp >/dev/null
latest="$(find /var/backups/tasksviewer -maxdepth 1 -type f -name 'tasksviewer-*.sqlite' -mmin -2160 | sort | tail -n 1)"
[[ -n "$latest" ]] || { echo "No recent verified backup"; exit 1; }
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
out="$tmp/$(basename "$latest").age"
age -r "$TASKSVIEWER_AGE_RECIPIENT" -o "$out" "$latest"
scp -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -- "$out" "$TASKSVIEWER_BACKUP_TARGET"
echo "Encrypted backup transferred: $(basename "$out")"
