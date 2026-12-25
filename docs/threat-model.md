# FinGuard Threat Model (v0.4, Phase 4)

Status: the "control" column is complete for every threat (Phase 2). The
"detection" column names the Wazuh rules (Phase 3, docs/detection.md). Each control names
the file or test that proves it.

## 1. Scope

In scope: the FinGuard API (auth, accounts, transfers, history, admin), its
PostgreSQL database, the Nginx reverse proxy, the container deployment, the
CI/CD pipeline and the logging path to the SIEM.

Out of scope: the Docker host OS / WSL itself, the Wazuh images themselves
(assumed trusted; their network exposure and credentials are covered in docs/hardening.md section 8), physical access, social engineering, real payment rails.

Assets, by value:
1. Account balances and transfer integrity
2. User credentials and session tokens
3. Customer data (usernames, transaction history)
4. Secrets (DB password, JWT signing key)
5. Security logs (the evidence the SIEM relies on)

## 2. Data flow diagram

```mermaid
flowchart LR
    subgraph Z0["Untrusted: attacker-net 172.28.10.0/24"]
        U[User / Attacker]
    end
    subgraph Z1["DMZ"]
        N[Nginx reverse proxy<br/>172.28.10.10 / 172.28.20.10]
    end
    subgraph Z2["Trusted: app-net 172.28.20.0/24 (internal)"]
        A[FinGuard API<br/>172.28.20.20]
        D[(PostgreSQL<br/>172.28.20.30)]
    end
    subgraph Z3["Host"]
        L[/Log files<br/>app.json, access.json/]
        G[Wazuh agent]
    end
    subgraph Z4["Monitoring (separate stack)"]
        W[Wazuh manager<br/>+ indexer + dashboard]
    end
    CI[CI/CD pipeline] -. image .-> A

    U -- "HTTPS (TLS 1.2/1.3), rate limited" --> N
    N -- "proxied request + X-Forwarded-For + X-Request-ID" --> A
    A -- "SQL" --> D
    A -- "JSON security events" --> L
    N -- "JSON access log" --> L
    L -- "read-only" --> G
    G -- "1514/1515 TLS" --> W
```

Trust boundaries (where checks must happen):
- **TB1** Internet / attacker-net → Nginx: all input is untrusted.
- **TB2** Nginx → API: only the proxy may set X-Forwarded-For (enforced by `--forwarded-allow-ips`).
- **TB3** API → DB: the API is the only client; parameterized queries only.
- **TB4** App/Nginx → log files → SIEM: one way; the app never reads from or knows about the SIEM.
- **TB5** CI/CD → deployment: only images that passed the security gate are deployed.

## 3. STRIDE analysis

| ID | Element | STRIDE | Threat | Control (prevent) | Detection (rule) | Phase |
|----|---------|--------|--------|-------------------|------------------|-------|
| T01 | Login | S | Credential brute force / stuffing | Argon2id hashes; generic error; **Nginx rate limit** 10/min per IP on login + register (burst 20) → 429; **account lockout** after 15 failures in 15 min for 15 min, same 401 answer as a bad password (`auth.py`, `test_lockout_*`) | 100111 brute force, 100115 stuffing, 100116 distributed, 100114 slow, 100113 / 100117 success after an attack; 100231 on 429 bursts | 1 ✅ 2 ✅ |
| T02 | Register / login | I | User enumeration (responses, timing) | Same error and status for unknown user, bad password and locked account; dummy hash for timing; 409 on register accepted risk | 100115 (many usernames from one IP) | 1 ✅ (partial) |
| T03 | Accounts | I/E | IDOR: reading other users' accounts by changing the ID | Ownership check on every object access (`get_owned_account`); **404 for both "not yours" and "missing"** (no ID enumeration); history uses the same check; ids bounded (1..2^31-1) (`test_accounts.py`) | 100120 → 100121 | 2 ✅ |
| T04 | Transfers | T | Transfer tampering: negative amounts, over limit, replay, race conditions | Server-side checks with their own reasons: amount > 0, max 2 decimals, no NaN/Inf, per-transfer limit 5,000 and daily limit 10,000, no same-account, no overdraft; source must be owned (404 otherwise); **required `Idempotency-Key`** + unique DB constraint (replay → 409); **both rows locked `FOR UPDATE` in id order** (no double spend, no deadlock); DB CHECK constraints (balance ≥ 0, amount > 0); money as integer cents (`transfers.py`, `test_transfers.py`) | 100130 → 100131; 100132 (stealing) | 2 ✅ |
| T05 | Admin | E | Privilege escalation: non-admin calling admin endpoints | Role check on the server with the role **from the DB**, never the token claim (`test_role_claim_in_token_is_not_trusted`); `extra="forbid"` blocks `role` in register (mass assignment); no API creates admins (CLI only, logged `create_admin_cli`) | 100140 → 100141; 100142 (admin created) | 2 ✅ |
| T06 | Tokens | S/T | JWT forgery, alg=none, expired, tampered or stolen tokens | Fixed algorithm list, signature + exp + iat + iss + **jti** required, 15 min TTL, secret from Docker secret; **logout revokes the jti** (denylist); 10 s clock-skew leeway (`test_token_with_alg_none_is_rejected`, `test_logout_revokes_the_token`) | 100150 → 100151 | 1 ✅ 2 ✅ |
| T07 | All inputs | T/I | SQL injection, XSS, malformed input | ORM (parameterized), strict Pydantic schemas, `extra="forbid"`, JSON-only API; Semgrep + Bandit in CI; CSP `default-src 'none'` | 100160; 100210-100216; 100221 endpoint scan; 100250-100251 server errors | 1 ✅ 2 ✅ |
| T08 | Repo / image | I | Secrets committed to git or baked into images | Docker secrets (files, never env values or image layers); `.gitignore`; **Gitleaks gate on the full git history** (a branch with a secret fails: `docs/reports/phase2/gate-run-secret-branch-FAIL.txt`); reviewed false positives pinned by fingerprint in `.gitleaksignore` | CI gate | 2 ✅ |
| T09 | Dependencies | T/E | Vulnerable library or base image | Full tree pinned **with sha256 hashes** (`--require-hashes`); **Trivy gates** on the lock file and on the built image (HIGH/CRITICAL with a fix fail the build); base pulled fresh + Debian security updates at build; pip removed from the runtime image; Hadolint + Checkov on Dockerfiles and the workflow; actions pinned by commit SHA | CI gate | 2 ✅ |
| T10 | Containers | E/T | Container compromise, file changes in the app, unexpected processes | Non-root numeric users, cap_drop ALL, no-new-privileges, **read-only root FS on app, Nginx, Postgres and attackers**, pids/memory/CPU limits, internal app-net, healthchecks | 100170; 100301-100307 containers; 100310 file integrity | 1 ✅ 2 ✅ |
| T11 | Logs | R/T | Log tampering or log injection to hide an attack | JSON serializer (no forged lines), truncation, read-only mount for the agent, log folder writable only by its producer; contract checked in CI (`check_log_contract.py`) | 100320 (log truncated) | 1 ✅ (partial) |
| T12 | Proxy / API | D | Request flooding, slow requests, large bodies | Body limit 64k; **rate limits** (login/register 10/min, API 20/s per IP, bursts 20/40) and **20 connections per IP** → 429; header/body/send timeouts 10 s (slowloris), upstream timeouts; container memory/CPU/pids limits; DB pool | 100230 → 100231 | 2 ✅ |
| T13 | Proxy | S | Spoofing source IP through X-Forwarded-For; Host header injection | Nginx overwrites XFF; app trusts it only from 172.28.20.10; **Host header allowlist** (unknown Host → 421, never echoed in redirects or sent upstream) | 100240 (unknown Host); XFF verified by test | 1 ✅ 2 ✅ |
| T14 | Transport | I/T | Eavesdropping or tampering on the client ↔ proxy link | **TLS 1.2/1.3 only** (Mozilla intermediate ciphers, no session tickets), HSTS, HTTP → HTTPS redirect; private lab CA so clients verify the certificate (no `verify=False`) | - | 2 ✅ |

## 4. Ranked top threats (likelihood × impact, 1-5)

| Rank | ID | Threat | L | I | Score | Why |
|------|----|--------|---|---|-------|-----|
| 1 | T03 | IDOR on accounts | 4 | 5 | 20 | The most common real fintech flaw; direct data exposure |
| 2 | T04 | Transfer tampering | 3 | 5 | 15 | Direct financial loss |
| 3 | T01 | Credential stuffing | 5 | 3 | 15 | Constant background attack on any login page |
| 4 | T05 | Privilege escalation | 3 | 5 | 15 | Admin = full control |
| 5 | T06 | Token forgery | 2 | 5 | 10 | Low likelihood with correct JWT handling, but total impact |
| 6 | T09 | Vulnerable dependency | 3 | 3 | 9 | Common; mitigated by CI scanning |
| 7 | T07 | Injection | 2 | 4 | 8 | ORM makes it unlikely; still probed by every scanner |
| 8 | T08 | Leaked secrets | 2 | 4 | 8 | Easy mistake, easy to prevent |

## 5. Accepted risks (updated in Phase 2)

- **T02 register 409:** `/register` returns 409 for an existing username, which
  reveals that it exists. Accepted for usability; detection covers enumeration
  bursts. Alternative for Phase 2: always return 202 and confirm out of band.
- ~~HTTP only~~ resolved in Phase 2 (TLS 1.2/1.3 on 8443).
- ~~No rate limiting~~ resolved in Phase 2 (Nginx limits + account lockout).
- **Lockout as a DoS lever (T01/T12):** an attacker who knows a username can
  keep it locked. Mitigated by the per-IP rate limit (15 failures need 1.5 min
  per IP) and a short lock (15 min); the SIEM sees it (`account_locked`). A
  production system would add per-IP + per-account risk scoring or CAPTCHA.
- **Brute-force burst allowance:** the login burst (20) lets a short burst
  through so the Phase 1 demo stays visible to the SIEM; sustained guessing is
  held to 10/min/IP. Distributed attacks (many IPs) are only detected (rule
  100116), not blocked.
- **Plain HTTP inside app-net:** Nginx → API traffic is unencrypted on the
  internal, non-routable network. Accepted for the lab.
- **Lab CA private key on the host** (`deploy/secrets/tls/ca.key`, 0600 in a
  0700 folder): whoever holds it can issue trusted certificates for the lab.
- **Revoked-token table grows** until rows expire (purged on each logout); fine
  at this scale, a TTL store (Redis) would be used in production.
- **Wazuh agent starts as root** inside its container (Wazuh requirement);
  capabilities trimmed. Documented exceptions in Semgrep/Checkov.
- **Row locks are not covered by the unit tests** (SQLite ignores
  `FOR UPDATE`). They are verified on PostgreSQL in the running stack with
  `simulations/race_transfer.py` and `smoke_test.py` (parallel logins): 10 parallel transfers of 200 from 1,000 →
  exactly 5 succeed, balance 0.00 (2026-12-05).
- ~~Log folder permissions~~ resolved by D-010: the repo is on the WSL
  filesystem, log folders are writable only by their producing container user,
  and `deploy/secrets/` is 0700.
