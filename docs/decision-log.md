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
