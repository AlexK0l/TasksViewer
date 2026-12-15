#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$(id -u)" == 0 ]]
CONFIG=/etc/tasksviewer-offsite.env
[[ -f "$CONFIG" && "$(stat -c '%u:%a' "$CONFIG")" == 0:600 ]] || { echo "Create root-owned mode-600 $CONFIG first"; exit 1; }
cat > /etc/systemd/system/tasksviewer-offsite.service <<'EOF'
[Unit]
Description=TasksViewer encrypted external backup
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile=/etc/tasksviewer-offsite.env
ExecStart=/bin/bash /opt/tasksviewer/deploy/offsite-backup-vps.sh
UMask=0077
TimeoutStartSec=600
EOF
cat > /etc/systemd/system/tasksviewer-offsite.timer <<'EOF'
[Unit]
Description=Daily encrypted external TasksViewer backup

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=30min

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl start tasksviewer-offsite.service
systemctl enable --now tasksviewer-offsite.timer
