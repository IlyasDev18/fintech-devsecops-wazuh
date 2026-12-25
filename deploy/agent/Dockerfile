# Wazuh agent in a container. It only READS the log folders (mounted read-only)
# and ships events to the manager. The app does not know it exists.
FROM debian:bookworm-slim

ARG WAZUH_VERSION=4.14.11

# pipefail: a failed curl in "curl | gpg" must fail the build (hadolint DL4006).
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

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

# Look for new, rotated or truncated logs every 5 s. The default (64 s) lets an
# intruder cut a log and refill it unseen (rule 100320).
RUN echo "logcollector.vcheck_files=5" >> /var/ossec/etc/local_internal_options.conf

COPY ossec.conf.template /opt/finguard/ossec.conf.template
COPY entrypoint.sh /opt/finguard/entrypoint.sh
RUN chmod 0755 /opt/finguard/entrypoint.sh

# Healthy = the agent daemon that ships events is running.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD ["pgrep", "-x", "wazuh-agentd"]

# checkov:skip=CKV_DOCKER_3: the Wazuh agent must start as root (accepted risk, see below)
# wazuh-control needs root to start its daemons; the daemons themselves drop
# to the "wazuh" user. Accepted risk (docs/threat-model.md); capabilities are
# trimmed in docker-compose.
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint
ENTRYPOINT ["/opt/finguard/entrypoint.sh"]
