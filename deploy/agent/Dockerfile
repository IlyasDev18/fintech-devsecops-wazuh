# Wazuh agent in a container. It only READS the log folders (mounted read-only)
# and ships events to the manager. The app does not know it exists.
FROM debian:bookworm-slim

ARG WAZUH_VERSION=4.14.11

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gnupg procps \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
    | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_VERSION}-1" \
 && apt-get purge -y gnupg \
 && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

COPY ossec.conf.template /opt/finguard/ossec.conf.template
COPY entrypoint.sh /opt/finguard/entrypoint.sh
RUN chmod 0755 /opt/finguard/entrypoint.sh

# wazuh-control needs root to start its daemons; the daemons themselves drop
# to the "wazuh" user. Capabilities are trimmed in docker-compose.
ENTRYPOINT ["/opt/finguard/entrypoint.sh"]
