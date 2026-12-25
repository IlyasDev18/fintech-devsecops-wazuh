#!/bin/bash
# Run the host-side helpers as systemd USER services (no root needed):
#   finguard-watch.service      container monitor (scripts/docker_watch.py), restarted if it dies
#   finguard-logrotate.timer    log rotation, hourly check (scripts/rotate_logs.sh)
#
#   scripts/install_services.sh [--remove]
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
UNITS="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

if [ "${1:-}" = "--remove" ]; then
    systemctl --user disable --now finguard-watch.service finguard-logrotate.timer || true
    rm -f "$UNITS"/finguard-watch.service "$UNITS"/finguard-logrotate.{service,timer}
    systemctl --user daemon-reload
    echo "removed"
    exit 0
fi

mkdir -p "$UNITS"
cat > "$UNITS/finguard-watch.service" <<UNIT
[Unit]
Description=FinGuard container monitor

[Service]
ExecStart=/usr/bin/python3 "$ROOT/scripts/docker_watch.py" run
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
UNIT
cat > "$UNITS/finguard-logrotate.service" <<UNIT
[Unit]
Description=FinGuard log rotation

[Service]
Type=oneshot
ExecStart="$ROOT/scripts/rotate_logs.sh"
UNIT
cat > "$UNITS/finguard-logrotate.timer" <<UNIT
[Unit]
Description=FinGuard log rotation, hourly check

[Timer]
OnCalendar=hourly

[Install]
WantedBy=timers.target
UNIT

"$ROOT/scripts/docker_watch.py" stop >/dev/null   # a manually started copy
systemctl --user daemon-reload
systemctl --user enable --now finguard-watch.service finguard-logrotate.timer
systemctl --user restart finguard-watch.service
# Linger: start at boot, not only once a terminal is open.
loginctl enable-linger "$USER" 2>/dev/null \
    || echo "note: services start with your first terminal. For boot: sudo loginctl enable-linger $USER"
systemctl --user --no-pager status finguard-watch.service | head -4
