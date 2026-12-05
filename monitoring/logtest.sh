#!/bin/bash
# Feed sample log lines to wazuh-logtest and show which rule fires.
# Usage: ./logtest.sh [samples-file]     (default: tests/logtest-samples.jsonl)
. "$(dirname "$0")/common.sh"
SAMPLES="${1:-tests/logtest-samples.jsonl}"
grep -v '^\s*$' "$SAMPLES" | $COMPOSE exec -T wazuh.manager /var/ossec/bin/wazuh-logtest 2>&1 \
  | grep -E "full event|	id: '|	level: '|	description: '|\*\*Alert" \
  | sed -e "s/^\*\*Phase 1.*//" -e "s/full event: '\(.\{0,90\}\).*/\n> \1.../" || true
