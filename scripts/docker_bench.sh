#!/bin/bash
# Run Docker Bench for Security (CIS Docker Benchmark) against this host and
# the FinGuard containers, and save the result in docs/reports/phase2/.
#
#   scripts/docker_bench.sh
#
# What it does: clones docker/docker-bench-security at a pinned release, builds
# its image, and runs it READ-ONLY with the host access it needs to audit the
# daemon (host PID/network namespaces, /etc, /var/lib and the Docker socket
# mounted read-only). It changes nothing, but it is a privileged audit
# container: read the upstream script first if you have any doubt.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
TAG=v1.6.1                               # latest release (CIS Docker Benchmark 1.6)
SRC="${XDG_CACHE_HOME:-$HOME/.cache}/docker-bench-security-$TAG"
OUT="$ROOT/docs/reports/phase2"
mkdir -p "$OUT"

[ -d "$SRC" ] || git clone --quiet --depth 1 --branch "$TAG" \
  https://github.com/docker/docker-bench-security.git "$SRC"
docker build --quiet -t "local/docker-bench-security:$TAG" "$SRC" >/dev/null

docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -v /etc:/etc:ro -v /var/lib:/var/lib:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v "$OUT:/out" \
  --label docker_bench_security \
  "local/docker-bench-security:$TAG" -i finguard -l /out/docker-bench.log \
  | sed 's/\x1b\[[0-9;]*m//g' | tee "$OUT/docker-bench-console.txt"

echo
echo "Saved: $OUT/docker-bench.log (summary at the end). Record the notes in docs/hardening.md."
