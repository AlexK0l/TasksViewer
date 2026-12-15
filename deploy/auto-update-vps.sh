#!/usr/bin/env bash
# Opt-in deployment of a green main commit. No GitHub token is required for the public repository.
set -Eeuo pipefail
umask 077
[[ "$(id -u)" == 0 ]] || { echo "Run as root"; exit 1; }
exec 9>/run/lock/tasksviewer-auto-update.lock
flock -n 9 || exit 0
APP=/opt/tasksviewer
MARKER=/var/lib/tasksviewer-deploy/last-successful
systemctl is-active --quiet tasksviewer.service || { echo "TasksViewer is not active; automatic update refused"; exit 1; }
cd "$APP"
[[ "$(git remote get-url origin)" == https://github.com/AlexK0l/TasksViewer.git || "$(git remote get-url origin)" == https://github.com/AlexK0l/TasksViewer ]] || { echo "Unexpected repository origin"; exit 1; }
[[ "$(git branch --show-current)" == main && -z "$(git status --porcelain --untracked-files=no)" ]] || { echo "Local changes or unexpected branch"; exit 1; }
git fetch origin main
target="$(git rev-parse origin/main)"
[[ "$target" =~ ^[a-f0-9]{40}$ ]]
git merge-base --is-ancestor HEAD "$target" || { echo "Non-fast-forward update refused"; exit 1; }
if [[ -f "$MARKER" && "$(cat "$MARKER")" == "$target" ]]; then echo "Already deployed $target"; exit 0; fi
if ! curl --noproxy '*' -fsS --max-time 20 -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/AlexK0l/TasksViewer/actions/runs?head_sha=$target&event=push&status=success&per_page=30" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(x.get("head_sha")==sys.argv[1] and x.get("head_branch")=="main" and x.get("name")=="TasksViewer tests" and x.get("conclusion")=="success" for x in d.get("workflow_runs",[])) else 1)' "$target"; then
    echo "No verified green main workflow or GitHub unavailable; skipping deployment"
    exit 0
fi
git merge --ff-only "$target"
bash deploy/upgrade-sqlite-vps.sh
install -d -m 0700 /var/lib/tasksviewer-deploy
printf '%s\n' "$target" > "$MARKER"
echo "Deployed $target"
