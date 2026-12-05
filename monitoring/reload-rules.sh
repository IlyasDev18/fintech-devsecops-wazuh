#!/bin/bash
# Apply rule changes: check the ruleset, then restart the manager.
. "$(dirname "$0")/common.sh"
$COMPOSE exec wazuh.manager /var/ossec/bin/wazuh-analysisd -t
$COMPOSE exec wazuh.manager /var/ossec/bin/wazuh-control restart
echo "Rules reloaded."
