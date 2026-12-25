# CI Pipeline: the Security Gate (Phase 2)

- **Workflow:** `.github/workflows/devsecops.yml` (GitHub Actions)
- **Gate logic:** `scripts/security_gate.sh`, the same script runs locally and in CI
- **Sample reports:** `docs/reports/phase2/`

## Flow

```mermaid
flowchart LR
    P[push / PR] --> G1[secrets<br/>gitleaks]
    P --> G2[sast<br/>semgrep + bandit]
    P --> G3[deps<br/>trivy fs]
    P --> G4[image<br/>build + trivy]
    P --> G5[dockerfile<br/>hadolint]
    P --> G6[iac<br/>checkov]
    P --> G7[tests<br/>pytest]
    G1 & G2 & G3 & G4 & G5 & G6 & G7 --> D[deploy<br/>compose up + smoke test<br/>+ log-contract check]
    D -->|main only| R[push image to GHCR]
```

The seven gates run in parallel (matrix, `fail-fast: false`, so every failing
gate shows). **Any finding fails its gate, and `deploy` only runs if all seven
pass.** That is the "a branch with a hardcoded secret fails, the clean branch
deploys" requirement.

## Gates

| Gate | Tool (pinned) | Scans | Fails on | Threat |
|------|---------------|-------|----------|--------|
| secrets | Gitleaks v8.30.1 | entire history of the pushed branch (`fetch-depth: 0`); locally also uncommitted changes | any finding not in `.gitleaksignore` | T08 |
| sast | Semgrep 1.188.0 (`p/python`, `p/owasp-top-ten`, `p/dockerfile`) + Bandit 1.9.4 | our code, Dockerfiles, nginx.conf | any Semgrep blocking finding; Bandit medium+ severity **and** confidence | T07 |
| deps | Trivy 0.77.0 `fs` | `app/requirements.txt` (hashed lock) | HIGH/CRITICAL with a fix available | T09 |
| image | Trivy 0.77.0 `image` | the built app image (OS + Python packages) | HIGH/CRITICAL with a fix available | T09 |
| dockerfile | Hadolint v2.15.1 | 3 Dockerfiles | warnings and above | T09/T10 |
| iac | Checkov 3.4.14 | Dockerfiles, the workflow, secrets framework | any failed check | T08-T10 |
| tests | pytest (from the hashed lock) | 60 behaviour + log-contract tests | any failure | all |
| deploy | Docker Compose | real stack (TLS, hardened) on the runner | smoke test or log-contract check fails | - |

**Why "with a fix available" (`--ignore-unfixed`):** a CVE with no fixed version
gives the developer nothing to do and would block every build. Such CVEs stay
visible in the JSON report and get re-checked on every run, because the base is
pulled fresh.

## Run it locally

```bash
scripts/security_gate.sh all          # everything (about 3-5 min on first run: image pulls)
scripts/security_gate.sh secrets      # one gate
ls reports/                            # JSON / XML reports (git-ignored)
```

Only Docker is needed. Every tool runs from its pinned image.

## Exceptions register

Every suppression is explicit, local and justified. Nothing is turned off globally.

| Where | What | Why |
|-------|------|-----|
| `.gitleaksignore` | 1 fingerprint: `PROJECT_PHASES_AND_LOG_CONTRACT.txt:264` | a row of the rule-map table (event filters) matched `generic-api-key`. Pinned to that commit + line, so the same text elsewhere still fails. |
| `deploy/nginx/nginx.conf` | `nosemgrep: request-host-used` on the `map $http_host` line | that map **is** the allowlist the rule asks for. The two real findings (`$host` in the redirect and upstream) were fixed. |
| `deploy/agent/Dockerfile` | `nosemgrep: missing-user-entrypoint`, `checkov:skip=CKV_DOCKER_3` | the Wazuh agent must start as root (accepted risk). |
| `simulations/Dockerfile` | `checkov:skip=CKV_DOCKER_2` (healthcheck) | idle tool box (`sleep infinity`), no service to check |
| `.hadolint.yaml` | DL3008 (pin apt versions) | Debian drops old versions from its archive, so pins break rebuilds. Security updates are applied and Trivy gates the result instead. |
| `.checkov.yaml` | skip paths `deploy/secrets`, `reports` | runtime secrets are git-ignored (Gitleaks guards git); reports are scanner output |

## Findings fixed because of the gate (2026-12-05)

| Gate | Finding | Fix |
|------|---------|-----|
| sast | Nginx used the client `Host` header in the redirect and upstream (Host header injection) | Host allowlist map, unknown Host → 421 |
| image | HIGH: urllib3, msgpack, setuptools (vendored in pip) | pip uninstalled from the runtime image |
| image | HIGH: OpenSSL (2 CVEs), zstd in the base image | `--pull` + `apt-get upgrade` at build |
| dockerfile | DL4006: `curl \| gpg` without pipefail in the agent image | `SHELL ["/bin/bash", "-o", "pipefail", "-c"]` |
| dockerfile | DL3066: non-numeric `USER` | numeric uid:gid |
| iac | CKV_DOCKER_2: no healthcheck in the agent image | `HEALTHCHECK pgrep wazuh-agentd` |

## Proof: a hardcoded secret fails the pipeline

Reproduced in a throwaway clone (`docs/reports/phase2/gate-run-secret-branch-FAIL.txt`):

```
clean branch (main) gate exit: 0
secret branch gate exit: 1
WRN leaks found: 1
  -> generic-api-key app/finguard/config.py:64 commit 931371c
     match: AWS_SECRET_ACCESS_KEY = "REDACTED"
```

Because Gitleaks scans the **history**, deleting the secret in a later commit
does not make the branch pass. The secret must be rotated and the history rewritten.

To see it on GitHub: push a branch that adds a fake key, and the `gate (secrets)`
job turns red while `deploy` is skipped.

## Workflow hardening

- Top-level `permissions: contents: read`. Only `deploy` gets `packages: write`,
  and it pushes only on `push` to `main`.
- Third-party actions pinned to **commit SHAs** (tags can be moved), with the
  version in a comment.
- `persist-credentials: false` on checkout. No `pull_request_target`.
- Checkov's `github_actions` framework checks the workflow itself (60 checks passed).
- Reports uploaded as artifacts (30 days) on success **and** failure.

## Status on GitHub

The workflow runs on every push and is green on `main` (first run 2026-12-06).

Red run for the report, still to do:
```bash
git switch -c demo-secret
echo "API_SECRET_KEY = \"$(openssl rand -hex 20)\"" >> app/finguard/config.py   # random, not a real key
git commit -am "demo: hardcoded secret"
git push -u origin demo-secret      # gate (secrets) turns red, deploy is skipped
# after the screenshot
git switch main && git push origin --delete demo-secret && git branch -D demo-secret
```

The gate scans the pushed branch only (`--log-opts=HEAD`). Before 2026-12-25 it scanned
every branch, so this demo would have turned `main` red as well.

Optional: protect `main` and require the `gate (*)` and `deploy` checks.
