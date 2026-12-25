#!/bin/bash
# Replace every default credential of the Wazuh stack (idempotent).
#
#   monitoring/secure.sh            create what is missing, apply it, start the SIEM
#   monitoring/secure.sh --rotate   new passwords for everything
#
# Files go to $SIEM_PRIVATE (default ~/finguard-siem/private, 0700, outside the repo):
#   passwords.env        dashboard login (admin), dashboard service user, Wazuh API user
#   internal_users.yml   indexer users: only admin and kibanaserver, bcrypt hashes.
#                        The upstream demo users (kibanaro, logstash, readall,
#                        snapshotrestore) have public passwords and are removed.
#   wazuh.yml, wazuh_manager.conf   upstream files with our API password / agent
#                        enrollment password switched on
. "$(dirname "$0")/common.sh"
[ -d "$WAZUH_DIR" ] || { echo "Run ./setup.sh first"; exit 1; }
UPSTREAM="$WAZUH_DIR/single-node/config"
ENROLL="$FINGUARD_MON_DIR/../deploy/secrets/wazuh_enroll.txt"
INDEXER_IMAGE="wazuh/wazuh-indexer:$WAZUH_VERSION"

mkdir -p "$SIEM_PRIVATE"
chmod 700 "$SIEM_PRIVATE"
python3 "$FINGUARD_MON_DIR/../scripts/init_secrets.py" >/dev/null   # makes wazuh_enroll.txt
chmod 644 "$ENROLL"   # in a 0700 folder; read by the agent container

if [ ! -s "$SIEM_PRIVATE/passwords.env" ] || [ "${1:-}" = "--rotate" ]; then
    # The Wazuh API wants upper and lower case, a digit and a symbol.
    python3 - > "$SIEM_PRIVATE/passwords.env" <<'PY'
import secrets, string
def make():
    body = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(28))
    return body + "-Aa1"
for name in ("SIEM_ADMIN_PASSWORD", "SIEM_DASHBOARD_PASSWORD", "SIEM_API_PASSWORD"):
    print(f"{name}={make()}")
PY
    chmod 600 "$SIEM_PRIVATE/passwords.env"
    echo "New passwords written to $SIEM_PRIVATE/passwords.env"
fi
load_passwords

# The password goes through the environment: arguments are visible in the process list.
bcrypt() {
    PW="$1" docker run --rm -e PW -e OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk --entrypoint bash "$INDEXER_IMAGE" \
        /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env PW 2>/dev/null | grep '^\$2'
}
ADMIN_HASH="$(bcrypt "$SIEM_ADMIN_PASSWORD")"
DASHBOARD_HASH="$(bcrypt "$SIEM_DASHBOARD_PASSWORD")"
[ -n "$ADMIN_HASH" ] && [ -n "$DASHBOARD_HASH" ] || { echo "hashing failed"; exit 1; }

cat > "$SIEM_PRIVATE/internal_users.yml" <<YML
---
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "$ADMIN_HASH"
  reserved: true
  backend_roles: ["admin"]
  description: "Dashboard login"
kibanaserver:
  hash: "$DASHBOARD_HASH"
  reserved: true
  description: "Dashboard service user"
YML
sed "s|password: .*|password: \"$SIEM_API_PASSWORD\"|" "$UPSTREAM/wazuh_dashboard/wazuh.yml" > "$SIEM_PRIVATE/wazuh.yml"
sed "s|<use_password>no</use_password>|<use_password>yes</use_password>|" \
    "$UPSTREAM/wazuh_cluster/wazuh_manager.conf" > "$SIEM_PRIVATE/wazuh_manager.conf"
grep -q "<use_password>yes" "$SIEM_PRIVATE/wazuh_manager.conf" || { echo "enrollment password not set"; exit 1; }
# Containers with other uids read these; the folder itself is 0700.
chmod 644 "$SIEM_PRIVATE"/*.yml "$SIEM_PRIVATE/wazuh_manager.conf"

$COMPOSE up -d --force-recreate
echo "Waiting for the indexer..."
for _ in $(seq 60); do
    $COMPOSE exec -T wazuh.indexer bash -c '</dev/tcp/127.0.0.1/9200' 2>/dev/null && break
    sleep 2
done
# Load the users into the running indexer (it only reads the file on its first start).
$COMPOSE exec -T wazuh.indexer bash -c '
  export JAVA_HOME=/usr/share/wazuh-indexer/jdk
  C=/usr/share/wazuh-indexer/config
  for _ in $(seq 15); do
    bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
      -f $C/opensearch-security/internal_users.yml -t internalusers -icl -nhnv \
      -cacert $C/certs/root-ca.pem -cert $C/certs/admin.pem -key $C/certs/admin-key.pem \
      -h wazuh.indexer > /tmp/securityadmin.log 2>&1 && exit 0
    sleep 4
  done
  tail -5 /tmp/securityadmin.log; exit 1'
echo "Done. Dashboard: https://localhost  user admin, password: SIEM_ADMIN_PASSWORD in $SIEM_PRIVATE/passwords.env"
