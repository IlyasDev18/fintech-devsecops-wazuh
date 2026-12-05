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
`finguard` containers, and saves `docs/reports/phase2/docker-bench.log`.

> **Status: not run yet.** The audit container needs host-level access (host
> PID namespace, Docker socket, `/etc`), so it has to be started by the
> machine's owner. Run the script, then fill in the table below from the log.

What to expect, and how to read it:

| CIS section | Expected | Why / response |
|-------------|----------|----------------|
| 1 Host configuration (auditd rules, separate partition for `/var/lib/docker`) | WARN | WSL2 dev VM, no auditd. Out of scope (threat model §1: the host OS is out of scope). A production host would add auditd rules for the Docker files. |
| 2 Daemon (`icc`, `userns-remap`, `live-restore`, `no-new-privileges` default, authorization plugin) | some WARN | Daemon-wide settings, deliberately left at defaults on a shared dev machine. Compensated per container: `no-new-privileges` and `cap_drop ALL` are set on every service, and app-net is internal. |
| 4 Images (4.1 user, 4.5 content trust, 4.6 healthcheck) | app/nginx/attacker PASS on 4.1; agent WARN | Agent runs as root (accepted risk). Content trust is not enabled: images are pinned by tag, scanned by Trivy, and built in CI. |
| 5 Runtime (5.4 privileged, 5.10 memory, 5.11 CPU, 5.12 read-only, 5.25 no-new-privileges, 5.28 pids) | PASS for app/nginx/db/attackers | Settings shown in §1. Expected WARN: agent 5.12 (writable FS), 5.7 for the published ports. |

| Result (fill in after the run) | Value |
|-------------------------------|-------|
| Score / checks | |
| Notable WARN and the decision taken | |

## 7. Supply chain (CI)

See `docs/ci-pipeline.md`: Gitleaks, Semgrep, Bandit, Trivy (lock file +
image), Hadolint and Checkov are failing gates. Actions are pinned by commit
SHA, tool images by version, the workflow token is read-only by default, and
`packages: write` is granted only to the deploy job, which pushes only from main.
