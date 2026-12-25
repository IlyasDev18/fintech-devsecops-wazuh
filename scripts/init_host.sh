#!/bin/bash
# One-time (idempotent) host preparation for the application stack:
#   1. generate secrets if missing
#   2. lock down the secrets folder
#   3. create the TLS CA + Nginx certificate if missing (scripts/init_tls.sh)
#   4. give each log folder to the container user that writes it
#
# Needs a Linux filesystem (WSL home or native Linux). On /mnt/c, chmod/chown
# have no effect (see docs/decision-log.md D-006).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"

python3 scripts/init_secrets.py

# Secrets: folder 0700 = no other host user can even list it.
# Files 0644 because Compose (non-swarm) bind-mounts them with host modes and
# they are read by two different container users (postgres uid 70, app uid 10001).
chmod 700 deploy/secrets
chmod 644 deploy/secrets/*.txt

scripts/init_tls.sh

# Log folders: only the producing container user may write.
#   app   -> uid 10001 (app/Dockerfile)
#   nginx -> uid 101   (nginx-unprivileged)
# The agent reads them read-only as root; your user can still read (0755/0644).
# chown needs root: a throwaway container does it without sudo.
mkdir -p deploy/logs/app deploy/logs/nginx deploy/logs/docker
# docker -> your user (scripts/docker_watch.py). It must exist before the agent
# starts: the agent looks for new files only every 64 s and would miss the first events.
touch deploy/logs/docker/events.json
docker run --rm -v "$ROOT/deploy/logs:/logs" alpine:3 sh -c '
  chown -R 10001:10001 /logs/app   && chmod 755 /logs/app
  chown -R 101:101     /logs/nginx && chmod 755 /logs/nginx
'

echo "Host prepared:"
ls -ld deploy/secrets deploy/secrets/tls deploy/logs/app deploy/logs/nginx
