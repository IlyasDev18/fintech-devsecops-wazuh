#!/bin/sh
# Render the agent config from env vars, start the agent, follow its log.
set -eu

: "${WAZUH_MANAGER:?WAZUH_MANAGER must be set (manager IP or hostname)}"
WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME:-finguard-docker-host}"
KEYS=/var/ossec/etc/client.keys
STORE=/keystore/client.keys

sed -e "s|__WAZUH_MANAGER__|${WAZUH_MANAGER}|g" \
    -e "s|__WAZUH_AGENT_NAME__|${WAZUH_AGENT_NAME}|g" \
    /opt/finguard/ossec.conf.template > /var/ossec/etc/ossec.conf
chown root:wazuh /var/ossec/etc/ossec.conf
chmod 0640 /var/ossec/etc/ossec.conf

# Reuse the key from a previous enrollment: otherwise the manager refuses a
# second agent with the same name for a while after a restart.
if [ -s "$STORE" ]; then
    cp "$STORE" "$KEYS"
    chown root:wazuh "$KEYS"
    chmod 0640 "$KEYS"
fi

# Password for enrolling with the manager (monitoring/secure.sh).
if [ -s /run/secrets/wazuh_enroll ]; then
    install -o root -g wazuh -m 0640 /run/secrets/wazuh_enroll /var/ossec/etc/authd.pass
fi

trap '/var/ossec/bin/wazuh-control stop; exit 0' TERM INT

/var/ossec/bin/wazuh-control start

# Keep the saved key in sync. Checking only once is not enough: the agent can
# re-enroll while running (e.g. after the manager was reinstalled), and a stale
# saved key makes the next restart fail with "Invalid ID" / "Duplicate name".
(
    while true; do
        if [ -s "$KEYS" ] && ! cmp -s "$KEYS" "$STORE" 2>/dev/null; then
            cp "$KEYS" "$STORE"
        fi
        sleep 15
    done
) &

tail -F /var/ossec/logs/ossec.log &
wait $!
