#!/usr/bin/env bash
# Safe in-place upgrade of TasksViewer only. Does not touch Caddy or other services.
set -Eeuo pipefail
umask 077
[[ "$(id -u)" == 0 ]] || { echo "Run as root"; exit 1; }
exec 8>/run/lock/tasksviewer-upgrade.lock
flock -n 8 || { echo "Another TasksViewer upgrade is running"; exit 1; }
APP=/opt/tasksviewer
RUNTIME=/usr/local/lib/tasksviewer
HOST=tasks.89-40-7-126.sslip.io
PORT=18081
UNIT=/etc/systemd/system/tasksviewer.service
DROP_DIR=/etc/systemd/system/tasksviewer.service.d
DROP="$DROP_DIR/50-sqlite.conf"
ENV=/etc/tasksviewer.env
NODE="$(command -v node || true)"
[[ "$NODE" == /usr/bin/node || "$NODE" == /usr/local/bin/node ]] || { echo "System-wide Node.js required"; exit 1; }
"$NODE" -e 'require("node:sqlite")' || { echo "Node.js 22.13+ with node:sqlite is required; do not upgrade shared Node automatically"; exit 1; }
for file in server.cjs workspace.cjs team.cjs totp.cjs index.html; do [[ -f "$APP/$file" ]]; done
"$NODE" --check "$APP/server.cjs"
"$NODE" --check "$APP/workspace.cjs"
"$NODE" --check "$APP/team.cjs"
"$NODE" --check "$APP/totp.cjs"
"$NODE" "$APP/server.cjs" --self-test
"$NODE" "$APP/test/sync-ui.cjs"
"$NODE" "$APP/test/team.cjs"
"$NODE" "$APP/test/totp.cjs"
for file in "$APP"/deploy/*.sh; do bash -n "$file"; done
if [[ ! -e "$UNIT" ]]; then
    echo "First install: migrate the existing Caddy password gate"
    bash "$APP/deploy/migrate-auth-vps.sh"
fi
[[ -f "$UNIT" && -f "$ENV" && -f "$RUNTIME/server.cjs" && -f "$RUNTIME/index.html" ]] || { echo "Unexpected service layout; inspect before proceeding"; exit 1; }
systemctl is-active --quiet tasksviewer.service || { echo "TasksViewer is not active; inspect its journal before upgrading"; exit 1; }
grep -Fq "WorkingDirectory=$RUNTIME" "$UNIT" || { echo "Unexpected runtime directory"; exit 1; }
BACKUP="$(mktemp -d /root/tasksviewer-upgrade.XXXXXX)"
for file in server.cjs workspace.cjs team.cjs totp.cjs index.html; do
    if [[ -f "$RUNTIME/$file" ]]; then cp -a "$RUNTIME/$file" "$BACKUP/$file"; fi
done
if [[ -f "$DROP" ]]; then cp -a "$DROP" "$BACKUP/50-sqlite.conf"; fi
# If this is a later release, make a consistent pre-upgrade DB snapshot.
if [[ -f /var/lib/tasksviewer/tasksviewer.sqlite ]]; then
    "$NODE" "$APP/workspace.cjs" --backup /var/lib/tasksviewer/tasksviewer.sqlite "$BACKUP/pre-upgrade.sqlite"
fi
echo "Rollback files: $BACKUP"
stage="install runtime"
rollback(){
    rc=$?
    if [[ "$rc" != 0 ]]; then
        set +e
        echo "Upgrade failed at $stage (exit $rc)" >&2
        journalctl -u tasksviewer.service -n 25 --no-pager >&2 || true
        for file in server.cjs workspace.cjs team.cjs totp.cjs index.html; do
            if [[ -f "$BACKUP/$file" ]]; then cp -a "$BACKUP/$file" "$RUNTIME/$file"; else rm -f "$RUNTIME/$file"; fi
        done
        if [[ -f "$BACKUP/50-sqlite.conf" ]]; then cp -a "$BACKUP/50-sqlite.conf" "$DROP"; else rm -f "$DROP"; fi
        systemctl daemon-reload
        if ! systemctl restart tasksviewer.service; then echo "WARNING: manual rollback required: $BACKUP" >&2; fi
        echo "Old runtime restored; SQLite data were not deleted or overwritten." >&2
    fi
}
trap rollback EXIT
for file in server.cjs workspace.cjs team.cjs totp.cjs index.html; do install -o root -g root -m 0644 "$APP/$file" "$RUNTIME/$file"; done
install -d -o root -g root -m 0755 "$DROP_DIR"
cat > "$DROP" <<'EOF'
[Service]
StateDirectory=tasksviewer
StateDirectoryMode=0700
UMask=0077
EOF
chmod 644 "$DROP"
stage="restart TasksViewer"
systemctl daemon-reload
systemctl restart tasksviewer.service
stage="check local API"
code=""
for attempt in $(seq 1 15); do
    code="$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $HOST" "http://127.0.0.1:$PORT/api/me" || true)"
    [[ "$code" == 401 ]] && break
    sleep 1
done
[[ "$code" == 401 ]] || { echo "Expected protected API HTTP 401, got $code"; exit 1; }
[[ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $HOST" "http://127.0.0.1:$PORT/login")" == 200 ]]
[[ -f /var/lib/tasksviewer/tasksviewer.sqlite ]]
stage="check HTTPS"
[[ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 10 "https://$HOST/api/me")" == 401 ]]
[[ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 10 "https://$HOST/login")" == 200 ]]
trap - EXIT
echo "SQLite workspace is ready."
# Backups are installed after the service upgrade succeeds. A backup setup error
# must not silently roll back a working service after users may have saved data.
install -d -o root -g root -m 0700 /var/backups/tasksviewer
install -o root -g root -m 0755 "$APP/deploy/backup-vps.sh" "$RUNTIME/backup-vps.sh"
cat > /etc/systemd/system/tasksviewer-backup.service <<EOF
[Unit]
Description=TasksViewer consistent SQLite backup

[Service]
Type=oneshot
User=root
Environment=TASKSVIEWER_NODE=$NODE
ExecStart=/bin/bash $RUNTIME/backup-vps.sh
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
EOF
cat > /etc/systemd/system/tasksviewer-backup.timer <<'EOF'
[Unit]
Description=Daily TasksViewer SQLite backup

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=15min

[Install]
WantedBy=timers.target
EOF
chmod 644 /etc/systemd/system/tasksviewer-backup.service /etc/systemd/system/tasksviewer-backup.timer
systemctl daemon-reload
systemctl enable --now tasksviewer-backup.timer
systemctl start tasksviewer-backup.service
install -o root -g root -m 0755 "$APP/deploy/monitor-vps.sh" "$RUNTIME/monitor-vps.sh"
cat > /etc/systemd/system/tasksviewer-monitor.service <<EOF
[Unit]
Description=TasksViewer health and resource monitor

[Service]
Type=oneshot
ExecStart=/bin/bash $RUNTIME/monitor-vps.sh
UMask=0077
NoNewPrivileges=yes
EOF
cat > /etc/systemd/system/tasksviewer-monitor.timer <<'EOF'
[Unit]
Description=Check TasksViewer every 15 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
EOF
chmod 644 /etc/systemd/system/tasksviewer-monitor.service /etc/systemd/system/tasksviewer-monitor.timer
systemctl daemon-reload
systemctl enable --now tasksviewer-monitor.timer
systemctl start tasksviewer-monitor.service || echo "WARNING: check journalctl -u tasksviewer-monitor.service"
install -d -m 0700 /var/lib/tasksviewer-deploy
git -C "$APP" rev-parse HEAD > /var/lib/tasksviewer-deploy/last-successful
echo "TasksViewer ready: https://$HOST"
echo "Database: /var/lib/tasksviewer/tasksviewer.sqlite"
echo "Daily verified backups: /var/backups/tasksviewer"
echo "Rollback files: $BACKUP"
