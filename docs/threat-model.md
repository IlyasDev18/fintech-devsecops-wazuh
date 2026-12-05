# FinGuard Threat Model (draft v0.1, Phase 1)

Status: draft. The STRIDE table and ranking are complete for the planned scope;
the "control" and "detection" columns are filled in as each phase lands.

## 1. Scope

In scope: the FinGuard API (auth, accounts, transfers, history, admin), its
PostgreSQL database, the Nginx reverse proxy, the container deployment, the
CI/CD pipeline and the logging path to the SIEM.

Out of scope: the Docker host OS / WSL itself, the Wazuh stack's own security
(assumed trusted), physical access, social engineering, real payment rails.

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

    U -- "HTTP(S) requests" --> N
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
| T01 | Login | S | Credential brute force / stuffing | Argon2id hashes, generic error message, rate limiting (Nginx), lockout (P2) | 100110/100111/100112/100113 | 1 ✅ |
| T02 | Register / login | I | User enumeration (responses, timing) | Same error and status for unknown user and bad password; dummy hash for timing; 409 on register accepted risk | 100110 reason=unknown_user bursts (P3) | 1 ✅ (partial) |
| T03 | Accounts | I/E | IDOR: reading other users' accounts by changing the ID | Ownership check on every object access | 100121 (P3) | 2 |
| T04 | Transfers | T | Transfer tampering: negative amounts, over limit, replay, race conditions | Server-side validation, limits, DB transaction with row lock, idempotency key | 100131 (P3) | 2 |
| T05 | Admin | E | Privilege escalation: non-admin calling admin endpoints | Role check on the server; role taken from DB, not from client input | 100141 (P3) | 2 |
| T06 | Tokens | S/T | JWT forgery, alg=none, expired or tampered tokens | Fixed algorithm list, signature + exp + iss required, short TTL, secret from Docker secret | 100150 (P1), correlation (P3) | 1 ✅ |
| T07 | All inputs | T/I | SQL injection, XSS, malformed input | ORM (parameterized), strict Pydantic schemas, extra="forbid", JSON-only API | 100160 (P1), Nginx SQLi/XSS rules (P3) | 1 ✅ (partial) |
| T08 | Repo / image | I | Secrets committed to git or baked into images | Docker secrets, .gitignore, Gitleaks gate in CI | CI gate (P2) | 2 |
| T09 | Dependencies | T/E | Vulnerable library or base image | Pinned versions, Trivy gate in CI, slim base images | CI gate (P2) | 2 |
| T10 | Containers | E/T | Container compromise, file changes in the app, unexpected processes | Non-root users, cap_drop ALL, no-new-privileges, read-only app FS, internal app-net | 100170 (P1), FIM + Docker events (P3) | 1 ✅ (partial) |
| T11 | Logs | R/T | Log tampering or log injection to hide an attack | JSON serializer (no forged lines), truncation, read-only mount for the agent, FIM on logs (P3) | FIM (P3) | 1 ✅ (partial) |
| T12 | Proxy / API | D | Request flooding, large bodies | Body size limit (64k), Nginx rate limiting (P2), DB pool limits | Nginx 429 bursts (P3) | 2 |
| T13 | Proxy | S | Spoofing source IP through X-Forwarded-For | Nginx overwrites XFF; app trusts it only from 172.28.20.10 | - (verified by test) | 1 ✅ |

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

## 5. Accepted risks (Phase 1)

- **T02 register 409:** `/register` returns 409 for an existing username, which
  reveals that it exists. Accepted for usability; detection covers enumeration
  bursts. Alternative for Phase 2: always return 202 and confirm out of band.
- **HTTP only:** TLS between the attackers and Nginx comes in Phase 2.
- **No rate limiting yet:** brute force is only detected, not slowed, in Phase 1.
- ~~Log folder permissions~~ resolved by D-010: the repo is on the WSL
  filesystem, log folders are writable only by their producing container user,
  and `deploy/secrets/` is 0700.
