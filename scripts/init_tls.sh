#!/bin/bash
# Create a private CA and a TLS certificate for Nginx (idempotent).
#
#   deploy/secrets/tls/ca.key      CA private key   (0600, stays on the host)
#   deploy/secrets/tls/ca.crt      CA certificate   (trusted by the attacker containers;
#                                                    import it in your browser if you like)
#   deploy/secrets/tls/server.key  Nginx key        (Docker secret)
#   deploy/secrets/tls/server.crt  Nginx cert, SAN: localhost, 127.0.0.1, 172.28.10.10
#
# A CA (instead of one self-signed cert) lets clients VERIFY the server rather
# than use "verify=False", which is what real attackers' victims should never do.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=deploy/secrets/tls
mkdir -p "$DIR"
chmod 700 deploy/secrets "$DIR"

if [ -f "$DIR/server.crt" ] && openssl x509 -checkend 604800 -noout -in "$DIR/server.crt" >/dev/null; then
  echo "TLS: certificate present and valid for 7+ days ($DIR/server.crt)"
  exit 0
fi

umask 077
if [ ! -f "$DIR/ca.key" ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/ca.key"
  openssl req -x509 -new -key "$DIR/ca.key" -sha256 -days 825 \
    -subj "/CN=FinGuard Lab CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$DIR/ca.crt"
fi

openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/server.key"
openssl req -new -key "$DIR/server.key" -subj "/CN=finguard.local" -out "$DIR/server.csr"
cat > "$DIR/server.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:finguard.local,DNS:localhost,IP:127.0.0.1,IP:172.28.10.10
EXT
openssl x509 -req -in "$DIR/server.csr" -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
  -days 397 -sha256 -extfile "$DIR/server.ext" -out "$DIR/server.crt"
rm -f "$DIR/server.csr" "$DIR/server.ext" "$DIR/ca.srl"

# The folder stays 0700 (no other host user can reach the files). server.key and
# ca.crt are 0644 because Compose (non-swarm) bind-mounts them with host modes and
# the container users (nginx uid 101, attacker uid 10002) must read them.
chmod 600 "$DIR/ca.key"
chmod 644 "$DIR/ca.crt" "$DIR/server.crt" "$DIR/server.key"
echo "TLS: new certificate issued:"
openssl x509 -noout -subject -enddate -ext subjectAltName -in "$DIR/server.crt"
