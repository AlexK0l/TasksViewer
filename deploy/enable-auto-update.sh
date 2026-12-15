#!/usr/bin/env bash
# Run explicitly to opt in to unattended updates of the TasksViewer repository.
set -Eeuo pipefail
[[ "$(id -u)" == 0 ]]
[[ -f /opt/tasksviewer/deploy/auto-update-vps.sh ]]
systemctl is-active --quiet tasksviewer.service
cat > /etc/systemd/system/tasksviewer-auto-update.service <<'EOF'
[Unit]
Description=TasksViewer verified GitHub update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash /opt/tasksviewer/deploy/auto-update-vps.sh
UMask=0077
TimeoutStartSec=600
EOF
cat > /etc/systemd/system/tasksviewer-auto-update.timer <<'EOF'
[Unit]
Description=Daily check for verified TasksViewer releases

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now tasksviewer-auto-update.timer
echo "Automatic updates enabled. Disable: systemctl disable --now tasksviewer-auto-update.timer"
