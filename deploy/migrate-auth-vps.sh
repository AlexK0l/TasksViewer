#!/usr/bin/env bash
# First migration from Caddy Basic Auth to TasksViewer browser login.
set -Eeuo pipefail
umask 077
[[ "$(id -u)" == 0 ]] || { echo "Run as root"; exit 1; }
APP=/opt/tasksviewer
# Root's git checkout can be private (0700). Run only a separate read-only copy.
RUNTIME=/usr/local/lib/tasksviewer
HOST=tasks.89-40-7-126.sslip.io
PORT=18081
CONF=/etc/caddy/tasksviewer.caddy
UNIT=/etc/systemd/system/tasksviewer.service
ENV=/etc/tasksviewer.env
NODE="$(command -v node || true)"
[[ "$NODE" == /usr/bin/node || "$NODE" == /usr/local/bin/node ]] || { echo "System-wide Node.js required"; exit 1; }
[[ -f "$APP/server.cjs" && -f "$APP/workspace.cjs" && -f "$APP/team.cjs" && -f "$APP/totp.cjs" && -f "$APP/index.html" && -f "$CONF" ]] || { echo "Missing expected files"; exit 1; }
[[ ! -e "$UNIT" && ! -e "$ENV" && ! -e "$RUNTIME" && ! -L "$RUNTIME" ]] || { echo "Already installed; stop and inspect before modifying"; exit 1; }
grep -Fq "import $CONF" /etc/caddy/Caddyfile || { echo "Expected Caddy import not found"; exit 1; }
grep -Fq "$HOST" "$CONF" && grep -q 'basic_auth' "$CONF" || { echo "Unexpected existing TasksViewer configuration"; exit 1; }
[[ -z "$(ss -H -ltn "sport = :$PORT")" ]] || { echo "Port $PORT already used"; exit 1; }
systemctl is-active --quiet caddy
"$NODE" -e 'require("node:sqlite")' || { echo "Node.js 22.13+ with node:sqlite is required; do not upgrade shared Node automatically"; exit 1; }
"$NODE" --check "$APP/server.cjs"
"$NODE" --check "$APP/workspace.cjs"
"$NODE" --check "$APP/team.cjs"
"$NODE" --check "$APP/totp.cjs"
"$NODE" "$APP/server.cjs" --self-test
read -r -s -p "New TasksViewer password (at least 8 characters): " PASS
echo
read -r -s -p "Confirm password: " CONFIRM
echo
[[ "$PASS" == "$CONFIRM" && "$(printf '%s' "$PASS" | wc -m)" -ge 8 ]] || { unset PASS CONFIRM; echo "Passwords do not match or are too short"; exit 1; }
unset CONFIRM
BACKUP="$(mktemp -d /root/tasksviewer-auth.XXXXXX)"
cp -a "$CONF" "$BACKUP/tasksviewer.caddy"
switched=0
runtime_created=0
stage="install runtime"
rollback() {
    rc=$?
    if [[ "$rc" != 0 ]]; then
        set +e
        unset PASS
        echo "ERROR: migration stopped at stage: $stage (exit $rc)" >&2
        if [[ -f "$UNIT" ]]; then
            systemctl status tasksviewer.service --no-pager -l >&2 || true
            journalctl -u tasksviewer.service -n 30 --no-pager >&2 || true
        fi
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
        if [[ "$runtime_created" == 1 ]]; then
            rm -f "$RUNTIME/server.cjs" "$RUNTIME/workspace.cjs" "$RUNTIME/team.cjs" "$RUNTIME/totp.cjs" "$RUNTIME/index.html"
            rmdir "$RUNTIME" || true
        fi
        systemctl daemon-reload
        echo "Migration failed; original TasksViewer configuration retained/restored. Backup: $BACKUP"
    fi
}
trap rollback EXIT

mkdir -m 0755 "$RUNTIME"
runtime_created=1
install -o root -g root -m 0644 "$APP/server.cjs" "$RUNTIME/server.cjs"
install -o root -g root -m 0644 "$APP/workspace.cjs" "$RUNTIME/workspace.cjs"
install -o root -g root -m 0644 "$APP/team.cjs" "$RUNTIME/team.cjs"
install -o root -g root -m 0644 "$APP/totp.cjs" "$RUNTIME/totp.cjs"
install -o root -g root -m 0644 "$APP/index.html" "$RUNTIME/index.html"
# Verify access as an unprivileged user before creating the service.
runuser -u nobody -- test -x "$RUNTIME"
runuser -u nobody -- test -r "$RUNTIME/server.cjs"
runuser -u nobody -- test -r "$RUNTIME/workspace.cjs"
runuser -u nobody -- test -r "$RUNTIME/team.cjs"
runuser -u nobody -- test -r "$RUNTIME/totp.cjs"
runuser -u nobody -- test -r "$RUNTIME/index.html"
runuser -u nobody -- "$NODE" "$RUNTIME/server.cjs" --self-test
stage="create credentials"
{
    printf 'TASKSVIEWER_HOST=%s\nTASKSVIEWER_PORT=%s\n' "$HOST" "$PORT"
    printf '%s' "$PASS" | "$NODE" "$APP/server.cjs" --init-password
} > "$ENV"
chmod 600 "$ENV"
stage="create systemd unit"
cat > "$UNIT" <<EOF
[Unit]
Description=TasksViewer password-protected web application
After=network.target

[Service]
Type=simple
DynamicUser=yes
WorkingDirectory=$RUNTIME
EnvironmentFile=$ENV
ExecStart=$NODE $RUNTIME/server.cjs
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
StateDirectory=tasksviewer
StateDirectoryMode=0700
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$UNIT"
systemctl daemon-reload
stage="start systemd service"
systemctl enable --now tasksviewer.service

stage="local login page"
LOCAL="http://127.0.0.1:$PORT"
code=""
for attempt in $(seq 1 10); do
    code="$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $HOST" "$LOCAL/login" || true)"
    [[ "$code" == 200 ]] && break
    sleep 1
done
[[ "$code" == 200 ]] || { echo "Expected HTTP 200 on local /login, received: $code" >&2; exit 1; }
stage="local authentication redirect"
code="$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $HOST" "$LOCAL/")"
[[ "$code" == 303 ]] || { echo "Expected HTTP 303 on local /, received: $code" >&2; exit 1; }
# Check the actual configured password without exposing it in process arguments.
stage="local password verification"
code="$(printf '%s' "$PASS" | curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $HOST" -H "Origin: https://$HOST" --data-urlencode 'username=admin' --data-urlencode 'password@-' "$LOCAL/api/auth/login")"
unset PASS
[[ "$code" == 303 ]] || { echo "Password verification failed: HTTP $code"; exit 1; }

# Replace only the TasksViewer site block; leave other sites untouched.
stage="configure Caddy reverse proxy"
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
stage="reload Caddy"
systemctl reload caddy
stage="HTTPS authentication redirect"
code="$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 10 "https://$HOST/")"
[[ "$code" == 303 ]] || { echo "Expected HTTP 303 over HTTPS, received: $code" >&2; exit 1; }
stage="HTTPS login page"
code="$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 10 "https://$HOST/login")"
[[ "$code" == 200 ]] || { echo "Expected HTTP 200 over HTTPS, received: $code" >&2; exit 1; }
trap - EXIT
echo "TasksViewer login ready: https://$HOST"
echo "Administrator username: admin"
echo "Backup: $BACKUP"
echo "Runtime: $RUNTIME (use deploy/upgrade-sqlite-vps.sh for future updates)"
