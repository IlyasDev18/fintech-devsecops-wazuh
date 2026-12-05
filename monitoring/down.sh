#!/bin/bash
# Stop the SIEM. Data volumes are kept (add -v to delete them).
. "$(dirname "$0")/common.sh"
$COMPOSE down "$@"
