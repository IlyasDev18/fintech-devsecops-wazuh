# Detection Engineering (Phase 3)

How FinGuard's attacks become Wazuh alerts, how that was tested, and what is
not detected. Rules: `monitoring/rules/finguard_rules.xml`. Latest live run:
`docs/reports/phase3/detection-results.md`.

## 1. Feeds

| Feed | Written by | Agent reads | Rules |
|------|-----------|-------------|-------|
| App security events | FinGuard API | `/logs/app/app.json` | 1001xx |
| Web access log | Nginx | `/logs/nginx/access.json` | 1002xx |
| Container activity | `scripts/docker_watch.py` (host) | `/logs/docker/events.json` | 10030x |
| File integrity | Wazuh syscheck, real time | `app/`, `deploy/nginx/` (read-only mounts) | 100310 |
| Log truncation | Wazuh logcollector, every 5 s | all three logs | 100320 |

## 2. Rules

Single events stay at level 3-8, except host events that are serious on their own (100302,
100303, 100310, 100320). Correlations are level 10+.

| Rule | Level | Detects | Logic | Threat | MITRE |
|------|-------|---------|-------|--------|-------|
| 100110 | 5 | Login failure | single | T01 | - |
| 100111 | 10 | Brute force | 10 failures / 120 s, same IP | T01 | T1110.001 |
| 100115 | 11 | Credential stuffing | same, different usernames | T01 T02 | T1110.004 |
| 100116 | 11 | Distributed brute force | 6 failures / 300 s, same username, different IPs | T01 | T1110.001 |
| 100113 | 12 | Success after any of the three | login success, same IP, 300 s | T01 | T1110, T1078 |
| 100120 → 100121 | 5 → 10 | IDOR probing | 5 refusals / 300 s, same user, different accounts | T03 | T1190, T1087 |
| 100130 → 100131 | 4 → 10 | Transfer abuse | 5 refusals / 120 s, same user | T04 | T1565 (1) |
| 100132 | 8 | Moving money out of someone else's account | single | T04 | T1565 (1) |
| 100140 → 100141 | 6 → 10 | Privilege escalation | 3 refused admin calls / 300 s, same IP | T05 | T1068 (2) |
| 100150 → 100151 | 4 → 10 | Token tampering | 5 forged, malformed or revoked tokens / 120 s, same IP | T06 | T1550.001 |
| 100152 | 3 | Missing or expired token | single, not counted as tampering | T06 | - |
| 100210 / 211 / 212 | 7 | SQL injection / XSS / path traversal | URL signature | T07 | T1190, T1083 |
| 100213 | 6 | Scanner user agent | signature | T07 | T1595.002 |
| 100214 | 10 | Web attack campaign | 5 of the above / 120 s, same IP | T07 | T1190, T1595.002 |
| 100220 → 100221 | 3 → 10 | Endpoint scan | 15 unknown paths / 60 s, same IP | T07 | T1595.003 |
| 100230 → 100231 | 3 → 10 | Request flood | 20 answers 429 / 60 s, same IP | T12 | T1499 |
| 100240 | 5 | Unknown Host header | single | T13 | T1190 |
| 100301 | 8 | `docker exec` in app, Nginx, database or agent | single | T10 | T1609 |
| 100302 | 10 | Process not on the container's allowlist | single | T10 | T1059 |
| 100303 | 12 | Foreign container on a FinGuard network | single | T10 | T1610 |
| 100304 / 305 | 5 / 3 | Container stopped / started | single | T10 | T1489 |
| 100310 | 10 | Deployed file added, changed or deleted | single | T10 | T1565.001 |
| 100320 | 12 | Security log truncated | single | T11 | T1070.002 |

(1) T1657 (Financial Theft) fits better, but the ATT&CK data shipped with Wazuh
4.14 does not contain it. (2) Approximate: T1068 is about exploiting software
bugs, here it is a refused business action.

The plan gave 100112 to credential stuffing. Phase 1 already used it for "login
success", so stuffing is 100115. 100114 is reserved for the slow brute force.

## 3. Tests

| Test | What it proves | Time |
|------|----------------|------|
| `python3 monitoring/tests/test_rules.py` | 55 cases through `wazuh-logtest`. Each correlation fires at its threshold and stays quiet one event below it, or for a harmless variation | ~10 s |
| `python3 monitoring/tests/run_simulations.py` | 18 live scenarios through the whole chain: expected alerts present, wrong ones absent, attack refused by the app | ~3.5 min (`--quick`: ~1.5 min) |

"Normal use" is one of the live scenarios. A customer who makes one of each
mistake raises no correlation alert.

The slow brute force needs its full 3 minutes: it has to outlast the 2-minute
window it evades.

## 4. Known gaps and limits

| Gap | Why | Plan |
|-----|-----|------|
| **Slow brute force** (`slow_brute_force.py`) | One try every 15 s keeps at most 9 failures in the 120 s window. It also avoids the lockout and the rate limit: in the test, the 13th try logs in with nothing above level 5 | Phase 4, rule 100114. The planned 20 failures per hour would miss this 12-try run, so the threshold must be lower |
| Payloads in a JSON body | Request bodies are never logged (contract rule 2) | Accepted: the app validates and logs `input.validation` |
| Several people behind one IP | IP-based rules treat them as one source. After an attack, the next genuine login from that IP raises 100113 | Phase 4 tuning |
| Processes that live less than 5 s | The process list is polled | Falco (stretch) sees every process |
| Truncated log that grows back within 5 s | Size is checked every 5 s | Accepted for the lab |
| Repeated alerts after a truncation | The agent reads the shortened file again from the start, so old events are alerted twice | Check the event's own `ts` field |
| Container monitor not running | `docker_watch.py` is started by hand and does not survive a reboot; nothing alerts when it stops | Phase 4: systemd user service + heartbeat |
| Development on the lab machine | Editing `app/` or running `docker exec` raises 100310 / 100301 | Expected: the working copy is the "deployed" copy here |
