#!/bin/bash
# One-time setup: fetch the official Wazuh docker files (pinned) and create
# the indexer TLS certificates.
. "$(dirname "$0")/common.sh"

if [ ! -d "$WAZUH_DIR" ]; then
    git clone --depth 1 --branch "v$WAZUH_VERSION" https://github.com/wazuh/wazuh-docker.git "$WAZUH_DIR"
else
    echo "wazuh-docker already present: $WAZUH_DIR"
fi

if [ ! -d "$WAZUH_DIR/single-node/config/wazuh_indexer_ssl_certs" ] || \
   [ -z "$(ls -A "$WAZUH_DIR/single-node/config/wazuh_indexer_ssl_certs" 2>/dev/null)" ]; then
    (cd "$WAZUH_DIR/single-node" && docker compose -f generate-indexer-certs.yml run --rm generator)
else
    echo "indexer certificates already generated"
fi

echo "Setup done. Replace the default passwords and start the SIEM with: ./secure.sh"
