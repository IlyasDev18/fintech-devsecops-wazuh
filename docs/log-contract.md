# FinGuard Log Format Contract v1 (Phase 2 update)

This file is the specification. The design analysis behind it is in
`PROJECT_PHASES_AND_LOG_CONTRACT.txt`, Part B.

- **Code:** `app/finguard/security_log.py` (enums, envelope, `log_event`)
- **Tests:** `app/tests/test_log_contract.py` (fails if the shape changes)
- **Consumer:** `monitoring/rules/finguard_rules.xml`

Changing a field name or enum value breaks the rules silently. Bump
`SCHEMA_VERSION` and update the rules in the same change.

## Transport

| Feed | Producer | File (host) | Format |
|------|----------|-------------|--------|
| App security events | FinGuard API | `deploy/logs/app/app.json` | JSON Lines, `schema: finguard.v1` |
| Web access | Nginx | `deploy/logs/nginx/access.json` | JSON Lines, `schema: finguard.nginx.v1` |
| Container activity | `scripts/docker_watch.py` | `deploy/logs/docker/events.json` | JSON Lines, `schema: finguard.docker.v1` |

The Wazuh agent reads the files (read-only mount) with `log_format json`.
No custom decoder is needed: Wazuh's JSON decoder exposes every key as a field.

**Wazuh field mapping (verified with wazuh-logtest 4.14.11):** most keys keep
their name (`data.event_type`, `data.reason`...), but keys that match Wazuh
static fields are mapped:

| Contract key | Wazuh field | Use in rules |
|--------------|-------------|--------------|
| `srcip` | `srcip` | `<same_srcip />`, `$(srcip)` |
| `user` | `dstuser` | `$(dstuser)`, `<same_user />` |
| `status` | `status` | |

## Envelope (every app event)

| Field | Type | Example | Notes |
|-------|------|---------|-------|
| schema | string | `finguard.v1` | contract version |
| ts | string | `2026-12-04T10:15:30.123Z` | UTC, ms precision |
| app | string | `finguard-api` | |
| event_type | enum | `auth.login` | see catalog |
| outcome | enum | `success` / `failure` | |
| reason | enum | `bad_password` | `""` on success |
| severity | string | `info` / `warning` / `high` | the app's view; Wazuh sets the real level |
| srcip | string | `172.28.10.11` | real client IP; named for Wazuh `same_srcip` |
| user | string | `alice` / `-` | authenticated user |
| user_id | int / null | `42` | |
| role | string | `customer` / `admin` / `-` | |
| method | string | `POST` | `-` for non-request events |
| path | string | `/api/accounts/{id}` | **route template**, not the raw URL |
| status | int / null | `401` | HTTP status returned |
| request_id | string | `c6e2d56e...` | set by Nginx (`X-Request-ID`), joins the two feeds |
| user_agent | string | `python-requests/2.32` | truncated to 256 |
| threat_id | string | `T01` | link to docs/threat-model.md |

## Event catalog

| event_type | outcome | reasons | extra fields | Threat | Rules | Status |
|------------|---------|---------|--------------|--------|-------|--------|
| auth.login | success / failure | bad_password, unknown_user, account_locked, rate_limited* | attempted_user; `lockout_started` (bool, on bad_password) | T01 | 100110-100117 | ✅ P1, lockout P2 |
| auth.register | success / failure | duplicate_user | attempted_user (failure) | T02 | - | ✅ P1 |
| auth.token | failure | missing_token, invalid_token, expired_token, malformed_token, **revoked_token** | - | T06 | 100150-100152 | ✅ P1, revoked P2 |
| auth.logout | success | - | - | - | - | ✅ P2 |
| account.access | success / failure | not_owner, not_found | target_account_id (int, null on the list endpoint), result_count (list/history) | T03 | 100120/100121 | ✅ P2 |
| transfer.create | success / failure | negative_amount, zero_amount, over_limit, insufficient_funds, same_account, not_owner, not_found, duplicate_request, rate_limited* | amount (string, 2 decimals), currency, from_account_id, to_account_id, idempotency_key; transfer_id (success); limit = `per_transfer` / `daily` (over_limit); side = `from` / `to` (not_owner / not_found) | T04 | 100130-100132 | ✅ P2 |
| admin.access | success / failure | forbidden_role, unauthenticated | admin_action (success: `list_users`, `list_transfers`, `create_admin_cli`), result_count | T05 | 100140/100141 | ✅ P2 |
| input.validation | failure | schema_error, suspicious_pattern* | fields (names only, comma-separated) | T07 | 100160 | ✅ P1 |
| app.lifecycle | success | startup, shutdown | - | T10 | 100170 | ✅ P1 |

\* In the enum but not emitted by the app: rate limiting happens in Nginx
(status 429, `rl: REJECTED` in the Nginx feed); `suspicious_pattern` is for
Phase 3 if needed.

### Phase 2 notes for rule writers

- **Same answer, different reason.** A customer asking for someone else's
  account gets **404**, exactly like a missing account (no ID enumeration).
  The log keeps the difference: `not_owner` vs `not_found`, plus
  `target_account_id`. IDOR probing = several `not_owner` with *different*
  `target_account_id` from one user.
- **Lockout looks like a bad password** to the client (401, same message);
  the log says `account_locked`. The failure that starts a lock has
  `severity: high` and `lockout_started: true`.
- **Two events for an unauthenticated admin call:** `auth.token`
  (why the token failed) and `admin.access` / `unauthenticated` (what was
  targeted). A customer calling an admin endpoint gives one
  `admin.access` / `forbidden_role` with `severity: high`.
- **Pulling money from another user's account** is `transfer.create` /
  `not_owner` / `side: from` with `severity: high`.
- **Status codes:** account and transfer ownership failures are 404; amount,
  limit and funds failures are 422; replay (`duplicate_request`) is 409;
  role failures are 403.
- `create_admin_cli` is logged without a request (`srcip`, `method`, `path` are `-`).

## API endpoints and their events

| Endpoint | Auth | Events |
|----------|------|--------|
| `POST /api/auth/register` | - | auth.register (also opens one EUR account) |
| `POST /api/auth/login` | - | auth.login |
| `POST /api/auth/logout` | bearer | auth.logout (token revoked) |
| `GET /api/auth/me` | bearer | auth.token on failure |
| `GET /api/accounts` | bearer | account.access |
| `GET /api/accounts/{account_id}` | bearer, owner | account.access |
| `GET /api/accounts/{account_id}/transactions` | bearer, owner | account.access |
| `POST /api/transfers` (header `Idempotency-Key`) | bearer, owner of source | transfer.create |
| `GET /api/admin/users`, `GET /api/admin/transfers` | bearer, role admin (from DB) | admin.access |

Every authenticated endpoint also emits `auth.token` when the token is missing
or bad, and every schema failure emits `input.validation`.

## Nginx feed

`schema, ts, app, srcip, method, url (raw URI), raw, protocol, tls, status, bytes, rt,
upstream_status, rl, referer, user_agent, request_id`. Defined in
`deploy/nginx/nginx.conf` with `escape=json`.

Phase 2 added two fields (backwards compatible, same schema version):
- `tls`: `TLSv1.3` / `TLSv1.2` on 8443, empty on the 8080 redirect server.
- `rl`: Nginx `$limit_req_status`: `PASSED`, `REJECTED` (answered 429), or
  empty when no limit applies. Brute force against the rate limit shows as
  bursts of `status: 429, rl: REJECTED` from one `srcip`.

Phase 4 added `raw`: the raw request line, only when Nginx could not parse the request
(`status: 400`, empty `url`). Empty otherwise.

A request with an unknown `Host` header is answered **421** and never reaches the app.

## Container feed

`schema, ts, app, event_type, container`, plus fields per event:

| event_type | extra fields | Rule |
|------------|--------------|------|
| container.exec | service, command | 100301 |
| container.process | service, command | 100302 |
| container.rogue | image, network | 100303 |
| container.stop | service, exit_code | 100304 |
| container.start | service, image | 100305 |
| monitor.stop / monitor.start | - | 100306 / 100307 |

## Rules for producers

1. One JSON object per line, built with a serializer (never string concatenation).
2. Never log passwords, tokens, cookies or request bodies. `log_event` refuses those keys.
3. Only enum values in event_type / outcome / reason.
4. User-controlled strings are truncated to 256 characters.
5. Every rejection path logs its event (checked by `app/tests/test_*.py`).
6. `scripts/check_log_contract.py <file>` validates a real log file against the
   enums in the code; the CI deploy job runs it after the smoke test.
