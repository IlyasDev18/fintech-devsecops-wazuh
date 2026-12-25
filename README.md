# FinGuard

A small fintech API built **secure by design**, deployed in hardened containers,
and watched by a **decoupled Wazuh SIEM** that detects the *patterns* of attack
attempts (brute force, probing, abuse) from structured logs.

> Working name: confirm the final title with the supervisor.

## Repository layout

```
app/            FinGuard API (FastAPI). security_log.py = the log contract in code
deploy/         Application stack: docker-compose, Nginx (TLS), Wazuh agent, logs/, secrets/
monitoring/     Decoupled SIEM: Wazuh single-node (official, pinned) + FinGuard rules
simulations/    Attacker container + attack scripts (each states its expected alert), smoke test
scripts/        Host setup (secrets, TLS), security gate, lock file, log-contract check, Docker Bench
.github/        CI: the DevSecOps pipeline (security gate -> deploy)
docs/           Threat model, log contract, hardening, CI pipeline, decision log, learning log, reports/
```

## Architecture

| Component | Network / IP | Role |
|-----------|--------------|------|
| attacker1 / attacker2 / attacker3 | attacker-net 172.28.10.11 / .12 / .13 | Run simulations from distinct IPs |
| Nginx (unprivileged) | attacker-net .10 + app-net .10 | Single entry point: TLS on 8443 (8080 redirects), rate limits, Host allowlist, JSON access log, sets X-Forwarded-For / X-Request-ID |
| FinGuard API | app-net 172.28.20.20 | Auth, accounts, transfers, history, admin; logs every rejection as JSON (log contract) |
| PostgreSQL | app-net 172.28.20.30 | Not reachable from attacker-net (app-net is internal) |
| Wazuh agent | agent-net | Reads `deploy/logs/` read-only, ships to the manager on host ports 1514/1515 |
| Wazuh manager / indexer / dashboard | separate compose project `finguard-siem` | Rules, alerts, dashboard |

The app never knows Wazuh exists. The only link is the agent's `WAZUH_MANAGER` address.

## Requirements

- Docker Engine + **Compose v2** (`docker compose version`). On WSL Ubuntu:
  `sudo apt install docker-compose-v2`
- About 6 GB free RAM when the SIEM runs (indexer heap capped at 1 GB)
- `vm.max_map_count >= 262144` (the Wazuh indexer needs it)

All commands below run in a Linux shell (WSL Ubuntu or native Linux), from the
repo folder. Keep the repo on the **Linux filesystem** (e.g. `~/siem-devsecops`),
not under `/mnt/c`: file permissions are part of the hardening. In WSL, open it
in VS Code with `code .` (WSL extension); use **WSL git**, not Windows git.

## Quick start

```bash
# 1. Host preparation (once): secrets, TLS CA + certificate, folder permissions
scripts/init_host.sh

# 2. SIEM (once: setup; then up/down as needed)
#    setup.sh puts the official Wazuh files in ~/finguard-siem/wazuh-docker
#    (native WSL filesystem, not the repo). secure.sh replaces every default password
#    and starts the SIEM; the first start downloads ~2-3 GB of images.
#    Later: monitoring/up.sh and monitoring/down.sh
cd monitoring && ./setup.sh && ./secure.sh && cd ..

# 3. Application stack
cd deploy && docker compose up -d --build
../scripts/install_services.sh    # container monitor + log rotation, start on their own

# 4. Check that everything works (every endpoint, through TLS)
docker compose exec attacker1 python /sims/smoke_test.py

# 5. Attack from attacker1 and watch the alerts
docker compose exec attacker1 python /sims/brute_force.py --setup --crack
```

Open the Wazuh dashboard at **https://localhost** (self-signed certificate), user
`admin`, password: `SIEM_ADMIN_PASSWORD` in `~/finguard-siem/private/passwords.env`.
In **Threat Hunting**, filter on `rule.groups: finguard`. You should see rules
100110 (each failure), 100114 and 100111 (brute force, T1110.001) and 100113
(attacked account logged in, T1110).

The app is also reachable from your browser at **https://localhost:8443**
(http://127.0.0.1:8080 redirects there). The certificate comes from the lab CA
in `deploy/secrets/tls/ca.crt`: import it into your browser to trust it, or use
`curl --cacert deploy/secrets/tls/ca.crt https://localhost:8443/...`.
Requests from the host appear with the Docker gateway IP, so always run
simulations from the attacker containers.

## API (Phase 2)

| Endpoint | Notes |
|----------|-------|
| `POST /api/auth/register` | opens one EUR account with 1,000.00 demo money |
| `POST /api/auth/login` / `POST /api/auth/logout` | JWT (15 min); logout revokes the token; lockout after 15 failures |
| `GET /api/auth/me` | |
| `GET /api/accounts`, `GET /api/accounts/{id}`, `GET /api/accounts/{id}/transactions` | owner only (others get 404) |
| `POST /api/transfers` | header `Idempotency-Key`; body `{"from_account_id", "to_account_id", "amount": "12.50"}`; limits 5,000 / transfer, 10,000 / day |
| `GET /api/admin/users`, `GET /api/admin/transfers` | role admin (from the DB) |

Create an admin (there is no API for it):
`docker compose exec app python -m finguard.manage create-admin <name>`
(asks for the password, minimum 16 characters).

## Useful commands

| Task | Command |
|------|---------|
| App tests (no Docker) | `cd app && pip install --require-hashes -r requirements-dev.txt && pytest` |
| **Security gate** (same as CI) | `scripts/security_gate.sh all` (or one gate: `secrets`, `sast`, `deps`, `image`, `dockerfile`, `iac`, `tests`) |
| Change dependencies | edit `app/requirements.in`, then `scripts/lock_deps.sh` |
| Check a log file against the contract | `scripts/check_log_contract.py deploy/logs/app/app.json` |
| Double-spend race check | `docker compose exec attacker2 python /sims/race_transfer.py` |
| Docker Bench (CIS) | `scripts/docker_bench.sh` (privileged read-only audit, see docs/hardening.md) |
| Follow app security events | `tail -f deploy/logs/app/app.json` |
| Agent status | `docker compose -f deploy/docker-compose.yml logs -f wazuh-agent` |
| **Rule tests** (offline, ~10 s) | `python3 monitoring/tests/test_rules.py` |
| **All attacks + alert check** (live, ~3.5 min) | `python3 monitoring/tests/run_simulations.py` (`--quick` skips the slow brute force) |
| Container monitor + log rotation | `scripts/install_services.sh` once; then `systemctl --user status finguard-watch` |
| New Wazuh passwords | `monitoring/secure.sh --rotate` |
| Test rules against sample lines | `monitoring/logtest.sh` |
| Apply rule changes | `monitoring/reload-rules.sh` |
| Stop everything | `docker compose -f deploy/docker-compose.yml down && monitoring/down.sh` |

## Security notes

- `monitoring/secure.sh` replaces all default Wazuh credentials and `up.sh` refuses
  to start without it. The dashboard, API and indexer listen on 127.0.0.1 only.
- `deploy/secrets/` (incl. the TLS CA key) and `monitoring/wazuh-docker/` (certificates) are git-ignored.
- Every push runs the DevSecOps pipeline (`docs/ci-pipeline.md`): secrets, SAST,
  dependency and image scans, Dockerfile/IaC checks and tests must all pass
  before the deploy job runs.

## Project phases

| Phase | Content | Status |
|-------|---------|--------|
| 1. Foundation & skeleton | Threat model draft, log contract, register/login, networks, Nginx, Wazuh ingestion, first rules | ✅ |
| 2. Secure build & DevSecOps | Accounts, transfers, admin; CI gate (SAST, secrets, Trivy, Hadolint, Checkov); TLS, rate limiting, hardening | ✅ |
| 3. Detection engineering | 8-10 rules, attacker scripts per threat, MITRE mapping, FIM/Docker events | ✅ (`docs/detection.md`) |
| 4. Evaluation & delivery | Coverage matrix, gap tuning, report, demo | Evaluation ✅ (`docs/evaluation.md`), report + demo to do |

See `PROJECT_PHASES_AND_LOG_CONTRACT.txt` and `docs/`.
