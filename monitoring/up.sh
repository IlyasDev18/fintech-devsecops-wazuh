#!/bin/bash
# Start the decoupled SIEM (manager, indexer, dashboard).
. "$(dirname "$0")/common.sh"
[ -d "$WAZUH_DIR" ] || { echo "Run ./setup.sh first"; exit 1; }
$COMPOSE up -d "$@"
echo
echo "Dashboard: https://localhost  (default login admin / SecretPassword - change it, see README)"
echo "Agent port: 1514/1515 on this host"
