# Sourced by the monitoring scripts.
set -eu
cd "$(dirname "$0")"
export FINGUARD_MON_DIR="$(pwd)"
WAZUH_VERSION="${WAZUH_VERSION:-4.14.11}"
# The official Wazuh files live OUTSIDE the repo, on the native WSL filesystem:
# the certificate generator sets file ownership, which /mnt/c ignores.
WAZUH_DIR="${WAZUH_DIR:-$HOME/finguard-siem/wazuh-docker}"
COMPOSE="docker compose -p finguard-siem -f $WAZUH_DIR/single-node/docker-compose.yml -f $FINGUARD_MON_DIR/docker-compose.override.yml"
# Credentials created by secure.sh, outside the repo.
export SIEM_PRIVATE="${SIEM_PRIVATE:-$HOME/finguard-siem/private}"
load_passwords() {
    set -a
    . "$SIEM_PRIVATE/passwords.env"
    set +a
}
if [ -s "$SIEM_PRIVATE/passwords.env" ]; then
    load_passwords
fi
