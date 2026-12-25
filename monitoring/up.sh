#!/bin/bash
# Start the decoupled SIEM (manager, indexer, dashboard).
. "$(dirname "$0")/common.sh"
[ -d "$WAZUH_DIR" ] || { echo "Run ./setup.sh first"; exit 1; }
[ -s "$SIEM_PRIVATE/passwords.env" ] || { echo "Run ./secure.sh first (it replaces the default passwords)"; exit 1; }
$COMPOSE up -d "$@"
echo
echo "Dashboard: https://localhost  (user admin, password: SIEM_ADMIN_PASSWORD in $SIEM_PRIVATE/passwords.env)"
echo "Agent port: 1514/1515 on this host"
