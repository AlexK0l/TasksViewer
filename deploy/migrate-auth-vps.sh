#!/usr/bin/env bash
# First migration from Caddy Basic Auth to TasksViewer browser login.
set -Eeuo pipefail
umask 077
[[ "$(id -u)" == 0 ]] || { echo "Run as root"; exit 1; }
APP=/opt/tasksviewer
HOST=tasks.89-40-7-126.sslip.io
PORT=18081
CONF=/etc/caddy/tasksviewer.caddy
UNIT=/etc/systemd/system/tasksviewer.service
ENV=/etc/tasksviewer.env
NODE="$(command -v node || true)"
[[ "$NODE" == /usr/bin/node || "$NODE" == /usr/local/bin/node ]] || { echo "System-wide Node.js required"; exit 1; }
[[ -f "$APP/server.cjs" && -f "$APP/index.html" && -f "$CONF" ]] || { echo "Missing expected files"; exit 1; }
[[ ! -e "$UNIT" && ! -e "$ENV" ]] || { echo "Already installed; stop and inspect before modifying"; exit 1; }
grep -Fq "import $CONF" /etc/caddy/Caddyfile || { echo "Expected Caddy import not found"; exit 1; }
grep -Fq "$HOST" "$CONF" && grep -q 'basic_auth' "$CONF" || { echo "Unexpected existing TasksViewer configuration"; exit 1; }
[[ -z "$(ss -H -ltn "sport = :$PORT")" ]] || { echo "Port $PORT already used"; exit 1; }
systemctl is-active --quiet caddy
"$NODE" --check "$APP/server.cjs"
"$NODE" "$APP/server.cjs" --self-test
read -r -s -p "New TasksViewer password (at least 12 characters): " PASS
echo
read -r -s -p "Confirm password: " CONFIRM
echo
[[ "$PASS" == "$CONFIRM" && "$(printf '%s' "$PASS" | wc -m)" -ge 12 ]] || { unset PASS CONFIRM; echo "Passwords do not match or are too short"; exit 1; }
unset CONFIRM
BACKUP="$(mktemp -d /root/tasksviewer-auth.XXXXXX)"
cp -a "$CONF" "$BACKUP/tasksviewer.caddy"
switched=0
rollback() {
    rc=$?
    if [[ "$rc" != 0 ]]; then
        set +e
        unset PASS
        if [[ "$switched" == 1 ]]; then
            cp -a "$BACKUP/tasksviewer.caddy" "$CONF"
            if ! caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile || ! systemctl reload caddy; then
                echo "WARNING: rollback of Caddy needs manual attention. Backup: $BACKUP"
                # Keep the new backend running if restoring the proxy failed.
                return
            fi
        fi
        systemctl disable --now tasksviewer.service 2>/dev/null || true
        rm -f "$UNIT" "$ENV"
        systemctl daemon-reload
        echo "Migration failed; original TasksViewer configuration retained/restored. Backup: $BACKUP"
    fi
}
trap rollback EXIT

{
    printf 'TASKSVIEWER_HOST=%s\nTASKSVIEWER_PORT=%s\n' "$HOST" "$PORT"
    printf '%s' "$PASS" | "$NODE" "$APP/server.cjs" --init-password
} > "$ENV"
chmod 600 "$ENV"
cat > "$UNIT" <<EOF
[Unit]
Description=TasksViewer password-protected web application
After=network.target

[Service]
Type=simple
DynamicUser=yes
WorkingDirectory=$APP
EnvironmentFile=$ENV
ExecStart=$NODE $APP/server.cjs
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$UNIT"
systemctl daemon-reload
systemctl enable --now tasksviewer.service

LOCAL="http://127.0.0.1:$PORT"
code=""
for attempt in $(seq 1 10); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $HOST" "$LOCAL/login" || true)"
    [[ "$code" == 200 ]] && break
    sleep 1
done
[[ "$code" == 200 ]]
[[ "$(curl -fsS -o /dev/null -w '%{http_code}' -H "Host: $HOST" "$LOCAL/")" == 303 ]]
# Check the actual configured password without exposing it in process arguments.
code="$(printf '%s' "$PASS" | curl -sS -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $HOST" -H "Origin: https://$HOST" --data-urlencode 'password@-' "$LOCAL/api/auth/login")"
unset PASS
[[ "$code" == 303 ]] || { echo "Password verification failed"; exit 1; }

# Replace only the TasksViewer site block; leave other sites untouched.
switched=1
cat > "$CONF" <<EOF
$HOST {
    encode gzip zstd
    reverse_proxy 127.0.0.1:$PORT
}
EOF
chown root:caddy "$CONF"
chmod 640 "$CONF"
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
systemctl reload caddy
[[ "$(curl -fsS -o /dev/null -w '%{http_code}' --max-time 10 "https://$HOST/")" == 303 ]]
[[ "$(curl -fsS -o /dev/null -w '%{http_code}' --max-time 10 "https://$HOST/login")" == 200 ]]
trap - EXIT
echo "TasksViewer login ready: https://$HOST"
echo "Backup: $BACKUP"
