# Decision Log

Each entry: what was decided, why, and what was rejected. Newest at the bottom.

## D-001 FastAPI for the application (2026-12-04)
**Decision:** Python + FastAPI + SQLAlchemy + PostgreSQL.
**Why:** Pydantic validation gives precise rejection reasons (e.g. `negative_amount`)
almost for free; small codebase; Bandit/Semgrep support Python well.
**Rejected:** Flask (more manual validation), Node.js (team more fluent in Python).

## D-002 Security events as JSON Lines in a dedicated file (2026-12-04)
**Decision:** The app writes one JSON object per line to `/var/log/finguard/app.json`,
bind-mounted to `deploy/logs/app/`.
**Why:** Wazuh's built-in JSON decoder handles it without custom XML decoders.
**Rejected:** Reading Docker's json-file logs: they wrap each line in
`{"log":"<escaped json>"}`, which means double decoding.

## D-003 Official Wazuh single-node stack + override file (2026-12-04)
**Decision:** `monitoring/setup.sh` clones `wazuh/wazuh-docker` at a pinned tag
(v4.14.11) into `~/finguard-siem/wazuh-docker` on the **native WSL filesystem**
(override with `WAZUH_DIR`). Our changes (custom rules, 1 GB indexer heap) live in
`monitoring/docker-compose.override.yml` inside the repo.
**Why outside the repo:** the certificate generator sets file ownership, which
`/mnt/c` ignores; the official files are not ours to version anyway.
**Why:** No need to maintain a copy of Wazuh's compose/certs config; upgrades =
change one version number.
**Rejected:** Hand-written Wazuh compose (error-prone certificates setup).

## D-004 Agent as a container reaching the manager via host ports (2026-12-04)
**Decision:** The agent runs in the app stack, on its own `agent-net`, and connects to
`host.docker.internal:1514/1515` (host-gateway) where the Wazuh stack publishes its ports.
**Why:** The two stacks start independently (true decoupling), and moving Wazuh to
another machine only changes `WAZUH_MANAGER`.
**Rejected:** A shared external `monitoring-net` (the app stack would fail when Wazuh is down).
**Revisit in Phase 3:** Docker events and FIM are easier from an agent installed
directly on the WSL host (no Docker socket mount needed).

## D-005 Docker Engine inside WSL2, repo kept on the Windows drive (2026-12-04)
**Decision:** Run Docker Engine in Ubuntu WSL2; keep the repo in `C:\Users\...`
and run compose from `/mnt/c/...`.
**Why:** Edit with Windows tools; tested that non-root containers can write logs there.
**Consequences:** `.gitattributes` forces LF line endings; the database uses a
named volume (Postgres cannot use `/mnt/c`); see D-006.

## D-006 Accepted: no Linux file permissions on bind mounts (2026-12-04)
**Decision:** Accept that files under `/mnt/c` all appear as `rwxrwxrwx`.
**Impact:** "Only the app user may write its log" and `chmod 600` on secrets cannot
be shown on this setup. Documented as a limitation; moving the repo into the WSL
filesystem restores it with no design change.

## D-007 Phase 1 runs HTTP only and without rate limiting (2026-12-04)
**Decision:** TLS and Nginx `limit_req` arrive in Phase 2.
**Why:** Keep the skeleton minimal; prove the log chain first.

## D-008 Argon2id + short-lived JWT (2026-12-04)
**Decision:** Argon2id password hashing (argon2-cffi defaults); HS256 JWT, 15 min TTL,
`exp/iat/sub/iss` required, algorithm list fixed.
**Why:** Current OWASP recommendation; fixed algorithm list blocks `alg=none`.

## D-009 Unprivileged images everywhere (2026-12-04)
**Decision:** `nginxinc/nginx-unprivileged` (uid 101), app runs as uid 10001,
`cap_drop: ALL` + `no-new-privileges` on every service, app filesystem read-only.
Capabilities are added back only where an entrypoint needs them (Postgres, Wazuh agent).

## D-010 Repo moved to the WSL filesystem; WSL git only (2026-12-04)
**Supersedes:** D-005 (repo on `/mnt/c`) and D-006 (no permissions).
**Decision:** The repo lives in `~/siem-devsecops` (ext4 inside WSL), is edited
with VS Code Remote-WSL, and versioned with WSL git (`core.fileMode=true`).
**Why:** Real Linux permissions (hardening can be demonstrated), file-change
notifications work (Phase 3 FIM), native speed, same environment as a Linux CI
runner, Docker + git + code in one place.
**Permissions now enforced** (set by `scripts/init_host.sh`):
- `deploy/secrets/` 0700: no other host user can list or read it. Files are 0644
  because Compose (non-swarm) bind-mounts them with host modes and two container
  users read them (postgres uid 70, app uid 10001).
- `deploy/logs/app` owned by uid 10001 and `deploy/logs/nginx` by uid 101: only the
  producing container can write its log; the host user and the agent can only read.
**Trade-off:** the code is inside the WSL virtual disk; a remote (push) is the backup.

## D-011 Ownership failures answer 404, not 403 (2026-12-05)
**Decision:** Reading or transferring from another user's account returns the same
404 as a missing account. The log keeps `not_owner` vs `not_found`.
**Why:** 403 would confirm that an account ID exists (enumeration). The SIEM still
gets the precise reason, which is all IDOR detection needs.
**Rejected:** 403 for not_owner (the Phase 1 contract example); it leaks existence.

## D-012 Transfers: integer cents, idempotency key, row locks (2026-12-05)
**Decision:** Money is stored as integer cents (BIGINT) and leaves the API as a string.
`POST /api/transfers` requires an `Idempotency-Key` header (unique per user in the DB).
Both account rows are locked `SELECT ... FOR UPDATE` in id order. DB CHECK
constraints back the rules (balance ≥ 0, amount > 0, distinct accounts).
**Why:** No float rounding, no replay, no double spend, no deadlock. Verified on
PostgreSQL with `simulations/race_transfer.py`.
**Amount validation:** `amount` has no `gt=0` in the schema on purpose, so a negative
amount is logged as the business reason `negative_amount` (an attack signal), not
as a generic `schema_error`.
**Rejected:** Decimal/NUMERIC (SQLite warnings in tests, no real gain); optimistic
version columns (more retry logic for the same result).

## D-013 One account per customer, opened at registration with demo money (2026-12-05)
**Decision:** Registration creates one EUR account with 1,000.00 (`OPENING_BALANCE_CENTS`).
No "open account" endpoint.
**Why:** Keeps the app tiny (brief: "keep the app tiny") while giving every user a
balance to attack. IDOR and transfer abuse are cross-user anyway.

## D-014 Lockout after 15 failures, above the SIEM threshold (2026-12-05)
**Decision:** 15 failed logins in 15 min lock the account for 15 min. A locked
login gets the same 401 as a bad password (logged `account_locked`). State lives in
a separate `login_throttle` table.
**Why:** Above the SIEM brute-force threshold (10 in 2 min), so the attack is
detected first and the "success after brute force" demo still works. A separate
table lets `create_all` add it to the Phase 1 database without a migration.
**Trade-off:** lockout can be abused to lock a known user (accepted risk in the threat model).

## D-015 Logout revokes tokens with a jti denylist (2026-12-05)
**Decision:** Tokens carry a random `jti`; logout stores it in `revoked_tokens` until
expiry; a reused token is rejected with the new reason `revoked_token`.
**Why:** Stateless JWTs cannot otherwise be ended early; `revoked_token` is a strong
"stolen token replay" signal for the SIEM. New enum value = contract change (documented).

## D-016 Admins only via a CLI; role from the database (2026-12-05)
**Decision:** `python -m finguard.manage create-admin <name>` (password from tty/stdin,
never argv). Authorization reads `user.role` from the DB, never the token claim.
**Why:** No API path can create or grant admin; a validly signed token that claims
"admin" still gets 403 (tested).

## D-017 TLS with a private lab CA, rate limits in Nginx (2026-12-05)
**Decision:** `scripts/init_tls.sh` creates a CA and an ECDSA server certificate
(SANs: localhost, 127.0.0.1, 172.28.10.10). Attackers trust the CA through
`REQUESTS_CA_BUNDLE`. Port 8080 only redirects. Rate limits: login/register
10/min/IP (burst 20), API 20/s/IP (burst 40), 20 connections/IP.
**Why:** Clients verify the server (no `verify=False` habits). Rate limiting at the
edge keeps load off Argon2. The burst keeps the Phase 1 brute-force demo visible
to the SIEM.
**Rejected:** One self-signed cert (clients would need `-k`); app-level rate
limiting (Nginx already sees every request and logs 429s for the SIEM).

## D-018 GitHub Actions + one gate script shared with local runs (2026-12-05)
**Decision:** CI platform = GitHub Actions (as planned in the phases document). The
workflow calls `scripts/security_gate.sh <gate>`; every tool runs from a pinned
container image.
**Why:** The same command on a laptop and in CI gives the same answer, the gate can be
shown without a remote, and moving to GitLab CI later only means rewriting the YAML.
Standard scope chosen: Hadolint + Checkov included.
**Rejected:** GitLab CI (a runner is installed, but the plan and the brief point to
Actions); marketplace actions per tool (versions drift, harder to run locally).

## D-019 Lock file with hashes via pip-tools (2026-12-05)
**Decision:** `requirements.in` / `requirements-dev.in` are the inputs;
`scripts/lock_deps.sh` generates `requirements*.txt` with sha256 hashes; images
and CI install with `--require-hashes`.
**Why:** Closes the Phase 1 lesson (a transitive package broke a rebuild) and blocks a
swapped or tampered package. The .in files pin the same 22 packages, so nothing
changed version.

## D-020 pip removed from the runtime image (2026-12-05)
**Decision:** `pip uninstall pip` after installing dependencies.
**Why:** Trivy's only HIGH Python findings were pip's vendored libraries; the app never
installs anything at runtime; an intruder loses an easy installer.

## D-021 Container events through a host script, not the Docker socket (2026-12-25)
**Decision:** `scripts/docker_watch.py` runs on the host, reads `docker events` and
`docker top`, and writes `deploy/logs/docker/events.json`, which the agent tails.
The agent stays in its container. **Closes the "revisit in Phase 3" of D-004.**
**Why:** Wazuh's docker-listener needs the Docker socket inside the agent container,
and control of that socket is root on the host. A log file keeps the one-way link
used by the other feeds.
**Rejected:** Socket mount (above); agent installed on the WSL host (needs root and a
second install path, gains little here).
**Trade-off:** one more process to start, and processes shorter than 5 s can be missed.

## D-022 Correlate on the user for business abuse, on the IP for anonymous abuse (2026-12-25)
**Decision:** IDOR and transfer rules group on `user_id`; login, token, admin and web
rules group on `srcip`.
**Why:** A logged-in attacker can change IP but not identity; an anonymous one has no
identity to group on. Failures on different accounts are required for IDOR, so a stale
bookmark reloaded eight times stays quiet.

## D-023 The slow brute force stays undetected in Phase 3 (2026-12-25)
**Decision:** No rule yet. `simulations/slow_brute_force.py` proves the gap, and rule ID
100114 is reserved.
**Why:** The plan keeps it for Phase 4, to show a gap being found, measured and closed.

## D-024 Slow brute force: 8 failures per account per hour, level 9 (2026-12-25)
**Supersedes:** D-023. **Decision:** rule 100114 counts per username, from any IP.
**Why:** see `docs/evaluation.md` section 2. Level 9 because a forgetful user can reach it.
**Rejected:** 20 per hour per IP (the first plan): the tested attack succeeds on try 13.

## D-025 "Success after an attack" follows the account, not the IP (2026-12-25)
**Decision:** 100113 fires when the *attacked account* logs in, from any IP. Only after
stuffing (100117) is the IP used, because the account that works is a new one.
**Why:** Removes the false alarm for other customers behind the same IP, and catches an
attacker who logs in from a different IP.

## D-026 SIEM credentials and ports (2026-12-25)
**Decision:** `monitoring/secure.sh` creates all Wazuh credentials outside the repo and
the override file binds the ports to 127.0.0.1 (agent ports: Docker bridge).
**Why:** The attacker network could reach the SIEM with public default passwords.
**Rejected:** Editing the cloned upstream files (lost on upgrade); passwords in the
override file (would be committed).

## D-027 Host helpers as systemd user services (2026-12-25)
**Decision:** `scripts/install_services.sh` installs the container monitor and hourly log
rotation as user units, with linger so that they start at boot.
**Why:** The monitor silently stayed off after a reboot. User units need no root.
**Note:** the user is in the `docker` group, which already equals root on this host.
