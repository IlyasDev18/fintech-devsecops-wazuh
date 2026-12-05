# FinGuard

A small fintech API built **secure by design**, deployed in hardened containers,
and watched by a **decoupled Wazuh SIEM** that detects the *patterns* of attack
attempts (brute force, probing, abuse) from structured logs.

> Working name: confirm the final title with the supervisor.

## Repository layout

```
app/            FinGuard API (FastAPI). security_log.py = the log contract in code
deploy/         Application stack: docker-compose, Nginx, Wazuh agent, logs/, secrets/
monitoring/     Decoupled SIEM: Wazuh single-node (official, pinned) + FinGuard rules
simulations/    Attacker container + attack scripts (each states its expected alert)
scripts/        Helpers (secret generation)
docs/           Threat model, log contract, decision log, learning log
```

## Architecture (Phase 1)

| Component | Network / IP | Role |
|-----------|--------------|------|
| attacker1 / attacker2 | attacker-net 172.28.10.11 / .12 | Run simulations from distinct IPs |
| Nginx (unprivileged) | attacker-net .10 + app-net .10 | Single entry point, JSON access log, sets X-Forwarded-For / X-Request-ID |
| FinGuard API | app-net 172.28.20.20 | Logs every rejection as JSON (log contract) |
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
# 1. Host preparation (once): secrets + folder permissions
scripts/init_host.sh

# 2. SIEM (once: setup; then up/down as needed)
#    setup.sh puts the official Wazuh files in ~/finguard-siem/wazuh-docker
#    (native WSL filesystem, not the repo). The first up downloads ~2-3 GB of images.
cd monitoring && ./setup.sh && ./up.sh && cd ..

# 3. Application stack
cd deploy && docker compose up -d --build

# 4. Attack from attacker1 and watch the alerts
docker compose exec attacker1 python /sims/brute_force.py --setup --crack
```

Open the Wazuh dashboard at **https://localhost** (self-signed certificate).
In **Threat Hunting**, filter on `rule.groups: finguard`. You should see rules
100110 (each failure), 100111 (brute force, T1110.001) and 100113 (success after
brute force, T1110).

The app is also reachable from your browser at http://127.0.0.1:8080. Requests
from the host appear with the Docker gateway IP, so always run simulations from
the attacker containers.

## Useful commands

| Task | Command |
|------|---------|
| App tests (no Docker) | `cd app && pip install -r requirements-dev.txt && pytest` |
| Follow app security events | `tail -f deploy/logs/app/app.json` |
| Agent status | `docker compose -f deploy/docker-compose.yml logs -f wazuh-agent` |
| Test rules against sample lines | `monitoring/logtest.sh` |
| Apply rule changes | `monitoring/reload-rules.sh` |
| Stop everything | `docker compose -f deploy/docker-compose.yml down && monitoring/down.sh` |

## Security notes

- Change the Wazuh default passwords before showing the stack to anyone
  (see the wazuh-docker documentation, "Change the password of Wazuh users").
- `deploy/secrets/` and `monitoring/wazuh-docker/` (certificates) are git-ignored.

## Project phases

| Phase | Content | Status |
|-------|---------|--------|
| 1. Foundation & skeleton | Threat model draft, log contract, register/login, networks, Nginx, Wazuh ingestion, first rules | ✅ |
| 2. Secure build & DevSecOps | Accounts, transfers, admin; CI gate (SAST, secrets, Trivy); TLS, rate limiting, hardening checks | |
| 3. Detection engineering | 8-10 rules, attacker scripts per threat, MITRE mapping, FIM/Docker events | |
| 4. Evaluation & delivery | Coverage matrix, gap tuning, report, demo | |

See `PROJECT_PHASES_AND_LOG_CONTRACT.txt` and `docs/`.
