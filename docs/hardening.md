# Hardening Notes (Phase 2)

What protects each layer, how it was verified, and what is accepted.
Evidence was collected on 2026-12-05 against the running stack (`deploy/`).

## 1. Containers

Common to every service (`x-hardening` anchor in `deploy/docker-compose.yml`):
`no-new-privileges`, `cap_drop: ALL`, `pids_limit: 200`, bounded stdout logs
(json-file, 3 × 10 MB), `restart: unless-stopped`.

| Service | User | Root FS | Caps added back | Memory / CPU | Healthcheck | Network |
|---------|------|---------|-----------------|--------------|-------------|---------|
| app | 10001:10001 (numeric) | read-only, tmpfs /tmp | none | 512 MB / 4 CPU* | `GET /health` (image) | app-net (internal) |
| nginx | 101 | read-only, tmpfs /tmp | none | 128 MB / 0.5 CPU | `wget /nginx-health` | attacker-net + app-net |
| db (Postgres 17) | postgres (entrypoint drops from root) | read-only, tmpfs /tmp, /var/run/postgresql | CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID | 512 MB / 1 CPU | `pg_isready` | app-net only |
| attacker1/2 | 10002 | read-only, tmpfs /tmp | none | 256 MB | - (idle tool box) | attacker-net |
| wazuh-agent | root → wazuh (Wazuh requirement) | writable (agent state) | + KILL | 512 MB | `pgrep wazuh-agentd` (image) | agent-net |

\* Argon2id uses 4 parallel lanes. With a 1-CPU quota the kernel throttled the
lanes and each login took 1.3 s instead of 0.14 s (learning log). The cap is 4 CPUs.

**Verified** (`docker inspect`, `docker compose exec`):

```
/finguard-app-1        ro=true pids=200 mem=536870912 caps=[] user=10001:10001
/finguard-nginx-1      ro=true pids=200 mem=134217728 caps=[] user=101
/finguard-db-1         ro=true pids=200 mem=536870912 caps=[CHOWN DAC_OVERRIDE FOWNER SETGID SETUID]
/finguard-attacker1-1  ro=true pids=200 mem=268435456 caps=[] user=10002
/finguard-wazuh-agent-1 ro=false pids=200 mem=536870912 caps=[CHOWN DAC_OVERRIDE FOWNER KILL SETGID SETUID]

app$ id                      -> uid=10001(finguard) gid=10001(finguard)
app$ python -m pip --version -> No module named pip
app$ touch /srv/x            -> Read-only file system
```

### App image (`app/Dockerfile`)

- `python:3.13-slim`, pulled fresh on every CI build (`--pull`), plus
  `apt-get upgrade` for Debian security fixes published after the base image
  (Trivy found HIGH OpenSSL/zstd CVEs that the newest base still had).
- Dependencies installed with `--require-hashes` from the lock file.
- **pip uninstalled** after the install. Its vendored urllib3, msgpack and
  setuptools were the image's only remaining HIGH findings, and removing pip
  leaves an intruder without an easy installer.
- Numeric `USER 10001:10001`, `HEALTHCHECK`, no build tools, docs/OpenAPI disabled.

## 2. Network

| Network | Subnet | Internet | Who |
|---------|--------|----------|-----|
| attacker-net | 172.28.10.0/24 | yes | attackers, Nginx |
| app-net | 172.28.20.0/24 | **no** (`internal: true`) | Nginx, app, Postgres |
| agent-net | default | yes (reaches the manager via the host) | Wazuh agent |

- Postgres is reachable **only** from app-net. Attackers have no route to it.
- Host ports bind to `127.0.0.1` only: 8443 (HTTPS), 8080 (redirect).

## 3. Edge: Nginx (`deploy/nginx/nginx.conf`)

| Control | Setting | Verified |
|---------|---------|----------|
| TLS | 1.2 / 1.3 only, Mozilla intermediate ciphers, no session tickets, ECDSA P-256 cert from a private lab CA (`scripts/init_tls.sh`) | attacker curl: `ssl_verify_result=0` (verified, no `-k`), `--tls-max 1.1` refused |
| HTTP | port 8080 only redirects (301) to `https://<allowed host>:8443` | `301 -> https://172.28.10.10:8443/...` |
| HSTS + headers | `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `CSP: default-src 'none'` (also on errors) | `curl -D -` |
| Host allowlist | `map $http_host $allowed_host`: unknown Host → **421**, never echoed in a redirect or sent upstream (Semgrep finding fixed) | `Host: evil.example` → 421 |
| Rate limit (T01) | login + register: 10 req/min/IP, burst 20 → 429 | 30 rapid logins: 26 × 401 then 429; logged `rl: REJECTED` |
| Rate limit (T12) | rest of the API: 20 req/s/IP, burst 40; 20 connections/IP | - |
| Slow requests | header/body/send timeouts 10 s, keepalive 15 s, upstream connect 5 s / read 15 s | - |
| Body size | 64 KB | - |
| Client IP | `X-Forwarded-For` overwritten with `$remote_addr`; app trusts it only from 172.28.20.10 | app log `srcip: 172.28.10.11` |
| Info leaks | `server_tokens off`, `X-Powered-By` hidden, uvicorn `--no-server-header` | `server: nginx` (no version) |

## 4. Application controls

Covered in `docs/threat-model.md` (T01-T06) and proven by `app/tests/`
(56 tests). Highlights: ownership checks with a uniform 404, transfer rules
with row locks and an idempotency key, role from the database, account lockout,
token revocation on logout.

Concurrency, verified on PostgreSQL (`simulations/race_transfer.py`):
10 parallel transfers of 200.00 from a 1,000.00 balance → `[201 × 5, 422 × 5]`,
final balance `0.00`.

## 5. Secrets and files on the host

| Item | Location | Mode | Notes |
|------|----------|------|-------|
| DB password, JWT key | `deploy/secrets/*.txt` | folder 0700, files 0644 | Docker secrets; 0644 because two container users read them (D-010) |
| TLS CA key | `deploy/secrets/tls/ca.key` | 0600 | never mounted in a container |
| TLS server key / cert, CA cert | `deploy/secrets/tls/` | 0644 in a 0700 folder | Docker secrets (`tls_key`, `tls_cert`, `ca_cert`) |
| App log | `deploy/logs/app` | owned by uid 10001 | only the app writes |
| Nginx log | `deploy/logs/nginx` | owned by uid 101 | only Nginx writes |

All of `deploy/secrets/` is git-ignored, and Gitleaks scans the full history in CI.

## 6. Docker Bench for Security (CIS Docker Benchmark)

Run it with `scripts/docker_bench.sh`. It pins the official
docker-bench-security v1.6.1, runs it read-only against the host and the
`finguard` containers, and saves `docs/reports/phase2/docker-bench-console.txt`.

**Result (2026-12-25):** 117 checks, score 2 on the first run, **6 after the fixes**.

| Finding | Before | After | Fix |
|---------|--------|-------|-----|
| 5.14 ports bound to 0.0.0.0 | 6 | 0 | Wazuh bound to 127.0.0.1 / the Docker bridge (section 8) |
| 5.11 no memory limit | 3 | 0 | limits on the Wazuh containers |
| 5.12 no CPU limit | 7 | 3 | limits on the agent and attackers; the Wazuh stack is left free |

Remaining warnings and the decision taken:

| CIS section | Why it stays |
|-------------|--------------|
| 1.1 auditd rules, separate partition for `/var/lib/docker` | WSL2 dev VM without auditd; the host OS is out of scope (threat model section 1). |
| 2 daemon settings (`icc`, `userns-remap`, `live-restore`, authorization plugin, userland proxy) | Daemon-wide, would affect every other project on this machine. Compensated per container: `no-new-privileges`, `cap_drop: ALL`, internal app-net. |
| 4.1 root user: agent, Wazuh manager, Postgres | Agent and manager need it. Postgres starts as root and drops to `postgres`. |
| 4.5 content trust | Images are pinned by tag and scanned by Trivy. |
| 4.6 health check on the attacker image | Idle tool box. |
| 5.2 / 5.3 AppArmor, SELinux | Not available in the WSL2 kernel. |
| 5.8 / 5.9 port 443 | Dashboard, on 127.0.0.1 only. |
| 5.13, 5.26, 5.27, 5.29 | Official Wazuh images: writable, no `no-new-privileges`, no health check, no PID limit. The SIEM is assumed trusted. The agent also needs a writable filesystem. |
| 5.15 restart policy | `unless-stopped` is wanted: the lab must come back after a restart. |

## 7. Supply chain (CI)

See `docs/ci-pipeline.md`: Gitleaks, Semgrep, Bandit, Trivy (lock file +
image), Hadolint and Checkov are failing gates. Actions are pinned by commit
SHA, tool images by version, the workflow token is read-only by default, and
`packages: write` is granted only to the deploy job, which pushes only from main.

## 8. The SIEM itself (Phase 4)

Found in the Phase 4 review: the official Wazuh compose publishes every port on
0.0.0.0 with public default passwords. The **attacker containers could reach the
indexer, the API and the dashboard** through the Docker host address, log in with a
default account and delete the alerts about themselves.

| Control | Verified from attacker1 / the host |
|---------|------------------------------------|
| Indexer 9200, API 55000, dashboard 443 on 127.0.0.1 only | attacker1: connection refused on all three |
| Random passwords for `admin`, `kibanaserver`, `wazuh-wui` (`monitoring/secure.sh`), stored in a 0700 folder outside the repo | old passwords: 401; new: 200 |
| Upstream demo users removed (kibanaro, logstash, readall, snapshotrestore) | 401 |
| Agent enrollment needs a password (Docker secret `wazuh_enroll`) | attacker1: `ERROR: Invalid password`; agent with the secret enrolls |

Port 1514 / 1515 stay reachable from containers, because the agent needs them. 1514
only accepts agents that hold a key.
