#!/usr/bin/env bash
# Local service health and backup freshness; no network telemetry.
set -Eeuo pipefail
bad=0
problem(){ echo "WARNING: $*" >&2; bad=1; }
systemctl is-active --quiet tasksviewer.service || problem "TasksViewer service inactive"
code="$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 5 -H 'Host: tasks.89-40-7-126.sslip.io' http://127.0.0.1:18081/api/me || true)"
[[ "$code" == 401 ]] || problem "Protected API health check returned $code"
available="$(df -B1 --output=avail /var/lib/tasksviewer | tail -n 1 | tr -d '[:space:]')"
if [[ ! "$available" =~ ^[0-9]+$ ]] || (( available < 1073741824 )); then problem "Less than 1 GiB free disk space"; fi
mem="$(awk '/MemAvailable:/{print $2}' /proc/meminfo)"
if [[ ! "$mem" =~ ^[0-9]+$ ]] || (( mem < 153600 )); then problem "Less than 150 MiB available RAM"; fi
latest="$(find /var/backups/tasksviewer -maxdepth 1 -type f -name 'tasksviewer-*.sqlite' -mmin -2160 -print -quit 2>/dev/null || true)"
[[ -n "$latest" ]] || problem "No SQLite backup in the last 36 hours"
if (( bad )); then exit 1; fi
echo "TasksViewer health OK; available disk bytes: $available; available memory KiB: $mem"
