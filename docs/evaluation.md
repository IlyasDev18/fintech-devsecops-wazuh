# Evaluation (Phase 4)

Measured on 2026-12-25 with `monitoring/tests/test_rules.py` (offline) and
`monitoring/tests/run_simulations.py` (live, whole chain). Raw results:
`docs/reports/phase3/` (before tuning) and `docs/reports/phase4/` (after).

## 1. Coverage matrix

"Prevented" = the app or Nginx refused the attack. "Phase 3 → 4" = detection before
and after tuning.

| Threat | Attack script | Prevented | Main rules | MITRE | Phase 3 → 4 |
|--------|---------------|-----------|------------|-------|-------------|
| T01 brute force | `brute_force.py` | slowed (rate limit, lockout) | 100114, 100111, 100113 | T1110.001, T1078 | detected → detected, 2 tries earlier |
| T01 slow brute force | `slow_brute_force.py` | **no**, by design of the test | 100114, 100113 | T1110.001, T1078 | **missed → detected** |
| T01 credential stuffing | `credential_stuffing.py` | slowed | 100115, 100117 | T1110.004 | detected → detected |
| T01 distributed brute force | `distributed_brute_force.py` | slowed | 100116 | T1110.001 | detected → detected |
| T02 user enumeration | covered by stuffing | partly (409 on register accepted) | 100115 | T1110.004 | detected → detected |
| T03 IDOR | `idor_probe.py` | yes | 100121 | T1190, T1087 | detected → detected |
| T04 transfer tampering | `transfer_abuse.py` | yes | 100131, 100132 | T1565 | detected → detected |
| T04 double spend | `race_transfer.py` | yes | 100131 | T1565 | detected → detected |
| T05 privilege escalation | `privilege_escalation.py` | yes | 100141 | T1068 | detected → detected |
| T05 rogue admin account | rule test only | - (CLI is allowed) | 100142 | T1136 | **missed → detected** |
| T06 token forgery | `token_tampering.py` | yes | 100151 | T1550.001 | detected → detected |
| T07 web attacks | `web_attack.py` | yes | 100210-100214 | T1190, T1595.002 | detected → detected |
| T07 disguised web attacks | `web_attack.py` + rule tests | yes | 100210, 100211, 100215, 100216 | T1190, T1027 | **mostly missed → detected** |
| T07 endpoint scan | `endpoint_scan.py` | yes | 100221 | T1595.003 | detected → detected |
| T01 T07 requests that crash the app | `smoke_test.py` + rule test | fixed, see section 6 | 100250, 100251 | T1190, T1499 | **missed → detected** |
| T10 container compromise | host scenarios | - | 100301-100303, 100310 | T1609, T1059, T1610, T1565.001 | detected → detected |
| T11 log tampering | host scenario | partly | 100320 | T1070.002 | detected → detected |
| T12 request flood | `flood.py` | yes (429) | 100231 | T1499 | detected → detected |
| T13 Host header injection | `web_attack.py` | yes (421) | 100240 | T1190 | detected → detected |
| T08, T09 secrets, dependencies | CI gates | yes | - (not a runtime threat) | - | - |
| T14 eavesdropping | - | TLS only | none | - | not detectable from logs |

## 2. Slow brute force: before and after

Same attack both times: one wrong password every 15 s, 12 tries, then the right one.

| | Phase 3 | Phase 4 |
|-|---------|---------|
| Highest alert during the attack | level 5 (single failures) | level 9 at the 8th try, 111 s after the start |
| Alert when the attacker logs in | level 3 (normal login) | **level 13, account compromised?** |

Why the new rule counts per account and not per IP: pausing or changing IP no longer
helps the attacker. Why 8 per hour and not the 20 first planned: this attack succeeds
on try 13, and the lockout stops anyone at 15 failures in 15 minutes, so 20 would
almost never be reached.

Much slower run (2026-12-25, live): one guess every 4 minutes, 8 guesses, then the right
password. Level 9 at the 8th guess, 29 minutes after the first, and level 13 at the login
4 minutes later. So the rule keeps its count over at least half an hour. The full 1-hour
window was not tested, and 7 guesses per hour or fewer still evade it (section 4).

## 3. False positives

| Case | Phase 3 | Phase 4 |
|------|---------|---------|
| Customer making one of each mistake | no correlation alert | no correlation alert |
| Another customer logs in from the IP that ran a brute force | level 12 | level 3 |
| Same, after credential stuffing | level 12 | level 12: only the IP links the login to the attack |
| 9 people behind one IP, one typo each | none | none |
| Forgetful user, 8 wrong passwords in an hour | none | level 9, then level 13 at the login |

The last row is the price of catching the slow attack. A single analyst check settles it.

These are designed cases, not a false positive *rate*: that needs real traffic, which a
lab does not have.

## 4. Evasion round

16 disguised versions of the Phase 3 attacks, in `test_rules.py` ("evasion", "evades").

- **Now caught:** SQL with comments, tabs, newlines or no spaces, or padded until the
  regex engine gives up; encoded letters
  (`%55NION`); double encoding (`%253C`); rare XSS event handlers; traversal above the
  site root, for which Nginx logged an empty URL.
- **Still evade, asserted as such in the tests:** a scanner with a browser user agent
  (until it hits 15 unknown paths), 7 tries per hour on one account, stuffing with fewer
  than 10 names per IP.

## 5. Speed

Median delay from event to alert: about 1 s. Time from the start of each attack to the
first alert: see `docs/reports/phase4/detection-results.md`. Most attacks take 2-9 s
including the attack itself.

## 6. Weaknesses found and fixed during the evaluation

| Weakness | Effect | Fix | Proof |
|----------|--------|-----|-------|
| Parallel wrong passwords collided on the failure counter | 7 of 8 answered 500 and **were never logged**: a parallel brute force was nearly invisible, and lockout miscounted | Row lock around the counter (`auth.py`) | `smoke_test.py`, live: 8 of 8 are 401 and logged |
| NUL byte in the username | 500, not logged | Treated as an unknown user | `test_login_with_nul_byte_is_a_logged_failure` |
| Username logged as typed | `Alice` and `ALICE` looked like two targets, which dodges per-account rules | Logged in lower case | `test_attempted_user_is_logged_in_lower_case` |
| Revoked token purged at `exp`, but accepted until `exp` + 10 s | A logged-out token could work again for up to 10 s | Purge after the leeway | `test_revoked_token_stays_revoked_during_the_leeway` |
| SIEM ports open to the attacker network, default passwords | The attacker could delete the evidence | `docs/hardening.md` section 8 | Checked from attacker1 |
| Distributed rule had no margin | Missed in one live run, when one of 12 tries hit the rate limit | Threshold 6 → 4 | 6 of 6 live rounds; it fires at the 10th or 11th failure |
| Contract logs never rotated | Disk fills up | `scripts/rotate_logs.sh`, hourly timer | Live rotation: no event lost, no false 100320 |
| Trivy gate ignored a failed database update | Could pass on old data | Fails instead | Tested with a broken database source |

A single app error on `POST /api/auth/login` now raises 100250, so a bug of the first
kind would be seen even if it came back.
