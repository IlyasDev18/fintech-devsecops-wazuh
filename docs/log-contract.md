# FinGuard Log Format Contract v1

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

The Wazuh agent reads both files (read-only mount) with `log_format json`.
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
| auth.login | success / failure | bad_password, unknown_user, account_locked, rate_limited | attempted_user | T01 | 100110-100113 | ✅ P1 |
| auth.register | success / failure | duplicate_user | attempted_user (failure) | T02 | - | ✅ P1 |
| auth.token | failure | missing_token, invalid_token, expired_token, malformed_token | - | T06 | 100150 | ✅ P1 |
| input.validation | failure | schema_error, suspicious_pattern | fields (names only, comma-separated) | T07 | 100160 | ✅ P1 |
| app.lifecycle | success | startup, shutdown | - | T10 | 100170 | ✅ P1 |
| auth.logout | success | - | - | - | - | P2 |
| account.access | success / failure | not_owner, not_found | target_account_id | T03 | 100120/100121 | P2 |
| transfer.create | success / failure | negative_amount, zero_amount, over_limit, insufficient_funds, same_account, not_owner, rate_limited, duplicate_request | amount (string), currency, from_account_id, to_account_id | T04 | 100130/100131 | P2 |
| admin.access | success / failure | forbidden_role, unauthenticated | - | T05 | 100140/100141 | P2 |

## Nginx feed

`schema, ts, app, srcip, method, url (raw URI), protocol, status, bytes, rt,
upstream_status, referer, user_agent, request_id`. Defined in
`deploy/nginx/nginx.conf` with `escape=json`.

## Rules for producers

1. One JSON object per line, built with a serializer (never string concatenation).
2. Never log passwords, tokens, cookies or request bodies. `log_event` refuses those keys.
3. Only enum values in event_type / outcome / reason.
4. User-controlled strings are truncated to 256 characters.
5. Every rejection path logs exactly one event (checked by `app/tests/test_auth.py`).
