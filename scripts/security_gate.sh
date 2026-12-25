#!/bin/bash
# FinGuard security gate: the SAME checks run locally and in CI
# (.github/workflows/devsecops.yml calls this script one gate at a time).
#
#   scripts/security_gate.sh all            # every gate, stops at the first failure
#   scripts/security_gate.sh secrets|sast|deps|image|dockerfile|iac|tests
#
# Every tool runs from a PINNED container image (no local installs, same
# versions everywhere). Each gate exits non-zero on a finding, which fails the
# pipeline. Reports go to $REPORT_DIR (default: reports/, git-ignored).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
REPORT_DIR="${REPORT_DIR:-$ROOT/reports}"
mkdir -p "$REPORT_DIR"
U="$(id -u):$(id -g)"

GITLEAKS_IMAGE=zricethezav/gitleaks:v8.30.1
SEMGREP_IMAGE=semgrep/semgrep:1.188.0
TRIVY_IMAGE=aquasec/trivy:0.77.0
HADOLINT_IMAGE=hadolint/hadolint:v2.15.1
CHECKOV_IMAGE=bridgecrew/checkov:3.4.14
PYTHON_IMAGE=python:3.13-slim
BANDIT_VERSION=1.9.4
APP_IMAGE="${APP_IMAGE:-finguard/app:ci}"

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

# T08: secrets in git. Scans the WHOLE history of the current branch (a secret
# removed in a later commit is still leaked). Not other branches: each is scanned on
# its own push, and one bad branch must not turn main red. Locally, also scans uncommitted changes to tracked files.
gate_secrets() {
  say "secrets: gitleaks (git history)"
  docker run --rm -u "$U" -v "$ROOT:/repo" -v "$REPORT_DIR:/reports" "$GITLEAKS_IMAGE" \
    git /repo --log-opts=HEAD --redact --no-banner --exit-code 1 \
    --report-format json --report-path /reports/gitleaks.json
  if [ -z "${CI:-}" ] && ! git diff --quiet HEAD 2>/dev/null; then
    say "secrets: gitleaks (uncommitted changes)"
    docker run --rm -u "$U" -v "$ROOT:/repo" "$GITLEAKS_IMAGE" \
      git /repo --pre-commit --redact --no-banner --exit-code 1
  fi
}

# T07 and friends: static analysis of our own code.
gate_sast() {
  say "sast: semgrep"
  docker run --rm -u "$U" -e HOME=/tmp -v "$ROOT:/src" -v "$REPORT_DIR:/reports" -w /src "$SEMGREP_IMAGE" \
    semgrep scan --metrics=off --error --quiet \
      --config p/python --config p/owasp-top-ten --config p/dockerfile \
      --exclude reports --json-output=/reports/semgrep.json --text
  say "sast: bandit (medium+ severity and confidence)"
  docker run --rm -u "$U" -e HOME=/tmp -v "$ROOT:/src" -v "$REPORT_DIR:/reports" -w /src "$PYTHON_IMAGE" sh -c "
    pip install --quiet --user --disable-pip-version-check --no-warn-script-location bandit==$BANDIT_VERSION &&
    python -m bandit -q -r app/finguard -ll -ii -f json -o /reports/bandit.json ||
    { python -m bandit -q -r app/finguard -ll -ii; exit 1; }"
}

# Trivy runner: JSON report (written by the host shell, so it belongs to the user)
# + a readable table; returns non-zero if a HIGH/CRITICAL vuln with a fix exists.
trivy() {
  local report="$1"; shift
  local status=0
  docker run --rm -v "$ROOT:/src:ro" -v "$REPORT_DIR:/reports" -v trivy-cache:/root/.cache/trivy \
    "$TRIVY_IMAGE" "$@" --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
    --format json > "$REPORT_DIR/$report" \
    || { echo "trivy could not run (database update failed?): not a clean result" >&2; return 1; }
  docker run --rm -v "$ROOT:/src:ro" -v "$REPORT_DIR:/reports" -v trivy-cache:/root/.cache/trivy \
    "$TRIVY_IMAGE" "$@" --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
    --skip-db-update --exit-code 1 || status=1
  return $status
}

# T09: known-vulnerable dependencies (lock file).
gate_deps() {
  say "deps: trivy filesystem (HIGH/CRITICAL with a fix available)"
  trivy trivy-deps.json fs /src/app
}

# T09: vulnerable OS packages / libraries in the image we ship.
gate_image() {
  say "image: build $APP_IMAGE"
  docker build --pull --quiet -t "$APP_IMAGE" app >/dev/null   # --pull: always the latest patched base
  docker save "$APP_IMAGE" -o "$REPORT_DIR/app-image.tar"
  say "image: trivy (HIGH/CRITICAL with a fix available)"
  local status=0
  trivy trivy-image.json image --input /reports/app-image.tar || status=1
  rm -f "$REPORT_DIR/app-image.tar"
  return $status
}

# Standard scope: Dockerfile best practices.
gate_dockerfile() {
  say "dockerfile: hadolint (fails on warnings; exceptions in .hadolint.yaml)"
  local f status=0
  for f in app/Dockerfile simulations/Dockerfile deploy/agent/Dockerfile; do
    echo "-- $f"
    docker run --rm -i -v "$ROOT/.hadolint.yaml:/.config/hadolint.yaml:ro" "$HADOLINT_IMAGE" \
      hadolint --failure-threshold warning - < "$f" || status=1
  done
  return $status
}

# Standard scope: IaC / CI config misconfigurations.
gate_iac() {
  say "iac: checkov (Dockerfiles + GitHub Actions; exceptions in .checkov.yaml)"
  docker run --rm -u "$U" -e HOME=/tmp -v "$ROOT:/repo" -v "$REPORT_DIR:/reports" -w /repo "$CHECKOV_IMAGE" \
    --config-file /repo/.checkov.yaml --output cli --output json --output-file-path console,/reports/checkov.json
}

# Behaviour + log contract tests, installed exactly from the hashed lock file.
gate_tests() {
  say "tests: pytest (behaviour + log contract)"
  docker run --rm -u "$U" -e HOME=/tmp -v "$ROOT/app:/src:ro" -v "$REPORT_DIR:/reports" "$PYTHON_IMAGE" sh -c '
    cp -r /src /tmp/app && cd /tmp/app &&
    pip install --quiet --user --disable-pip-version-check --no-warn-script-location --require-hashes -r requirements-dev.txt &&
    python -m pytest -p no:cacheprovider -o addopts="-q" --junitxml=/reports/pytest.xml'
}

GATES=(secrets sast deps image dockerfile iac tests)
case "${1:-all}" in
  all) for g in "${GATES[@]}"; do "gate_$g"; done; say "ALL GATES PASSED (reports in $REPORT_DIR)" ;;
  secrets|sast|deps|image|dockerfile|iac|tests) "gate_$1"; say "gate '$1' passed" ;;
  *) echo "usage: $0 [all|${GATES[*]// /|}]" >&2; exit 2 ;;
esac
