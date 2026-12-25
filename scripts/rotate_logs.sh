#!/bin/bash
# Rotate the app and Nginx contract logs when they exceed MAX_MB (keeps 5 old files).
# scripts/docker_watch.py rotates its own log.
#
#   scripts/rotate_logs.sh [--force]
#
# Each file belongs to the container user that writes it, so the rename runs inside
# that container. The app reopens its log by itself; Nginx is told to. The agent
# follows the new file. When it rotates, expect alert 100301 (docker exec).
set -euo pipefail
MAX_MB="${MAX_MB:-20}"
cd "$(dirname "$0")/.."

rotate() {  # container, path on the host, path in the container
    [ -f "$2" ] || return 0
    local size; size=$(stat -c %s "$2")
    if [ "${FORCE:-}" != 1 ] && [ "$size" -lt $((MAX_MB * 1024 * 1024)) ]; then return 0; fi
    docker exec "$1" sh -c '
        for i in 4 3 2 1; do [ -f "$0.$i" ] && mv "$0.$i" "$0.$((i + 1))"; done
        mv "$0" "$0.1"' "$3"
    echo "rotated $2 ($size bytes)"
}

[ "${1:-}" = "--force" ] && FORCE=1
rotate finguard-app-1 deploy/logs/app/app.json /var/log/finguard/app.json
before=$(stat -c %i deploy/logs/nginx/access.json 2>/dev/null || echo none)
rotate finguard-nginx-1 deploy/logs/nginx/access.json /var/log/nginx-json/access.json
after=$(stat -c %i deploy/logs/nginx/access.json 2>/dev/null || echo rotated)
[ "$before" = "$after" ] || docker exec finguard-nginx-1 nginx -s reopen 2>/dev/null
