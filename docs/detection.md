# Detection Engineering (Phases 3 and 4)

How FinGuard's attacks become Wazuh alerts, how that was tested, and what is
not detected. Rules: `monitoring/rules/finguard_rules.xml`. Latest live run:
`docs/reports/phase4/detection-results.md`. Coverage matrix and tuning history:
`docs/evaluation.md`.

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
| 100116 | 11 | Distributed brute force | same username from several IPs, 300 s; fires at about the 10th failure | T01 | T1110.001 |
| 100114 | 9 | Slow brute force | 8 failures / 3600 s, same username, any IP | T01 | T1110.001 |
| 100113 | 13 | Attacked account logs in | success on a username attacked in the last 3600 s (100111, 100114, 100116), any IP | T01 | T1110, T1078 |
| 100117 | 12 | Login from a stuffing IP | success, same IP as 100115, 300 s | T01 | T1110.004, T1078 |
| 100120 → 100121 | 5 → 10 | IDOR probing | 5 refusals / 300 s, same user, different accounts | T03 | T1190, T1087 |
| 100130 → 100131 | 4 → 10 | Transfer abuse | 5 refusals / 120 s, same user | T04 | T1565 (1) |
| 100132 | 8 | Moving money out of someone else's account | single | T04 | T1565 (1) |
| 100140 → 100141 | 6 → 10 | Privilege escalation | 3 refused admin calls / 300 s, same IP | T05 | T1068 (2) |
| 100142 | 8 | Admin created from the command line | single | T05 | T1136 |
| 100150 → 100151 | 4 → 10 | Token tampering | 5 forged, malformed or revoked tokens / 120 s, same IP | T06 | T1550.001 |
| 100152 | 3 | Missing or expired token | single, not counted as tampering | T06 | - |
| 100210 / 211 / 212 | 7 | SQL injection / XSS / path traversal | URL signature | T07 | T1190, T1083 |
| 100215 | 7 | Obfuscated URL | encoded letters or double encoding | T07 | T1190, T1027 |
| 100216 | 6 | Malformed request | Nginx answered 400 | T07 | T1190 |
| 100213 | 6 | Scanner user agent | signature | T07 | T1595.002 |
| 100214 | 10 | Web attack campaign | 5 of the above / 120 s, same IP | T07 | T1190, T1595.002 |
| 100220 → 100221 | 3 → 10 | Endpoint scan | 15 unknown paths / 60 s, same IP | T07 | T1595.003 |
| 100230 → 100231 | 3 → 10 | Request flood | 20 answers 429 / 60 s, same IP | T12 | T1499 |
| 100250 → 100251 | 7 → 10 | Application errors | 5 answers 500 / 120 s, same IP | T07 T11 | T1190, T1499 |
| 100240 | 5 | Unknown Host header | single | T13 | T1190 |
| 100301 | 8 | `docker exec` in app, Nginx, database or agent | single | T10 | T1609 |
| 100302 | 10 | Process not on the container's allowlist | single | T10 | T1059 |
| 100303 | 12 | Foreign container on a FinGuard network | single | T10 | T1610 |
| 100306 / 307 | 8 / 3 | Container monitor stopped / started | single | T10 | T1562.001 |
| 100304 / 305 | 5 / 3 | Container stopped / started | single | T10 | T1489 |
| 100310 | 10 | Deployed file added, changed or deleted | single | T10 | T1565.001 |
| 100320 | 12 | Security log truncated | single | T11 | T1070.002 |

(1) T1657 (Financial Theft) fits better, but the ATT&CK data shipped with Wazuh
4.14 does not contain it. (2) Approximate: T1068 is about exploiting software
bugs, here it is a refused business action.

The plan gave 100112 to credential stuffing. Phase 1 already used it for "login
success", so stuffing is 100115.

Wazuh does not count an event twice: the failure that raises 100114 (8th) is not
counted by 100111, which therefore fires at the 11th failure of a fast attack on one
account. Against several accounts it fires at the 10th.

## 3. Tests

| Test | What it proves | Time |
|------|----------------|------|
| `python3 monitoring/tests/test_rules.py` | 85 cases through `wazuh-logtest`. Each correlation fires at its threshold and stays quiet one event below it, or for a harmless variation. Includes an evasion round | ~10 s |
| `python3 monitoring/tests/run_simulations.py` | 18 live scenarios through the whole chain: expected alerts present, wrong ones absent, attack refused by the app | ~3.5 min (`--quick`: ~1.5 min) |

"Normal use" is one of the live scenarios. A customer who makes one of each
mistake raises no correlation alert.

The slow brute force needs its full 3 minutes: it has to outlast the 2-minute
window of the fast rule.

## 4. Known gaps and limits

| Gap | Why | Plan |
|-----|-----|------|
| Very slow brute force: 7 tries per hour or fewer on one account | Below the threshold of 100114 | Accepted: 168 guesses a day against a 12-character minimum password |
| Stuffing with fewer than 10 names per IP in 2 min | Below the threshold of 100115 | Accepted, needs IP reputation or a leaked-password check |
| Payloads in a JSON body | Request bodies are never logged (contract rule 2) | Accepted: the app validates and logs `input.validation` |
| Several people behind one IP | After a brute force, only the attacked account raises an alert when it logs in (fixed in Phase 4). After *stuffing* any login from that IP raises 100117, because only the IP links them | Accepted: the analyst checks the user |
| Processes that live less than 5 s | The process list is polled | Falco (stretch) sees every process |
| Truncated log that grows back within 5 s | Size is checked every 5 s | Accepted for the lab |
| Repeated alerts after a truncation | The agent reads the shortened file again from the start, so old events are alerted twice | Check the event's own `ts` field |
| Container monitor killed with SIGKILL | A normal stop raises 100306, a hard kill does not | systemd restarts it within 5 s (100307 shows the restart) |
| Development on the lab machine | Editing `app/` or running `docker exec` raises 100310 / 100301 | Expected: the working copy is the "deployed" copy here |
