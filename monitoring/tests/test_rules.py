#!/usr/bin/env python3
"""Offline rule tests: feed log lines to wazuh-logtest and check which rules fire.

Loading the ruleset costs ~2 s per session and the manager does it serially, so
cases share a few sessions. isolate() gives every case its own IPs, user ids and
usernames, the keys all correlations group on, so counters cannot leak from one
case to another. Each correlation is tested on both sides: the pattern fires it,
and one event less (or a harmless variation) does not.
No attack is run and no alert is stored. The SIEM must be up (monitoring/up.sh).

  python3 monitoring/tests/test_rules.py [-v] [name-filter]
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

MANAGER = "finguard-siem-wazuh.manager-1"
A, B = "172.28.10.11", "172.28.10.12"


def app(event_type: str, outcome: str = "failure", reason: str = "", ip: str = A, **kw) -> str:
    e = {"schema": "finguard.v1", "app": "finguard-api", "event_type": event_type, "outcome": outcome,
         "reason": reason, "srcip": ip, "user": "-", "user_id": None, "path": "/x", "status": 400}
    return json.dumps({**e, **kw})


def login(user: str = "alice", ip: str = A, ok: bool = False) -> str:
    if ok:
        return app("auth.login", "success", ip=ip, user=user, user_id=1, attempted_user=user)
    return app("auth.login", reason="bad_password", ip=ip, attempted_user=user)


def idor(target: int, uid: int = 7) -> str:
    return app("account.access", reason="not_owner", user=f"u{uid}", user_id=uid, target_account_id=target)


def transfer(reason: str, uid: int = 7, side: str | None = None) -> str:
    extra = {"side": side} if side else {}
    return app("transfer.create", reason=reason, user=f"u{uid}", user_id=uid, amount="-5.00",
               from_account_id=3, to_account_id=4, **extra)


def admin(ip: str = A) -> str:
    return app("admin.access", reason="forbidden_role", ip=ip, user="bob", user_id=7)


def token(reason: str, ip: str = A) -> str:
    return app("auth.token", reason=reason, ip=ip)


def web(url: str = "/", status: int = 404, ip: str = A, ua: str = "curl/8") -> str:
    return json.dumps({"schema": "finguard.nginx.v1", "app": "nginx", "srcip": ip, "method": "GET",
                       "url": url, "status": status, "user_agent": ua})


def docker(event_type: str, **kw) -> str:
    return json.dumps({"schema": "finguard.docker.v1", "event_type": event_type,
                       "container": "finguard-app-1", **kw})


# name, lines, rules that must fire, rules that must NOT fire
CASES: list[tuple[str, list[str], set[int], set[int]]] = [
    ("login: single failure", [login()], {100110}, {100111}),
    ("login: single success", [login(ok=True)], {100112}, {100113}),
    ("brute force", [login()] * 11, {100111}, {100115, 100116}),
    ("brute force: 9 is below the threshold", [login()] * 9, {100110}, {100111, 100115}),
    ("brute force: 5+5 from two IPs is not per-IP", [login(ip=A)] * 5 + [login("bob", ip=B)] * 5, set(), {100111}),
    ("success after brute force", [login()] * 11 + [login(ok=True)], {100111, 100113}, set()),
    ("success after a few typos", [login()] * 3 + [login(ok=True)], {100112}, {100113}),
    ("attacked account logs in from another IP", [login()] * 10 + [login(ok=True, ip=B)], {100113}, set()),
    ("another customer behind the attacker's IP", [login()] * 10 + [login("carol", ok=True)], {100112},
     {100113, 100117}),
    ("fast attack still counts as brute force", [login()] * 12, {100114, 100111}, {100115}),
    ("slow rule: 8 failures on one account", [login()] * 8, {100114}, {100111}),
    ("slow rule: 7 is below the threshold", [login()] * 7, {100110}, {100114}),
    ("slow rule: a new IP for every try", [login(ip=f"172.28.10.{20 + i}") for i in range(8)],
     {100116}, {100111}),
    ("slow rule: 9 people, one typo each", [login(f"p{i}") for i in range(9)], set(), {100114, 100115}),
    ("success after a slow brute force", [login()] * 8 + [login(ok=True)], {100114, 100113}, set()),
    ("credential stuffing", [login(f"user{i}") for i in range(10)], {100115}, {100111}),
    ("success after stuffing", [login(f"user{i}") for i in range(10)] + [login("user99", ok=True)],
     {100115, 100117}, {100113}),
    ("distributed brute force", [login(ip=ip) for _ in range(6) for ip in (A, B)], {100116}, {100111}),
    ("distributed, by an IP that was just stuffing",
     [login(f"n{i}", B) for i in range(9)] + [login(ip=ip) for _ in range(6) for ip in (A, B)],
     {100115, 100116}, set()),
    ("distributed: own typos on phone and laptop", [login(ip=ip) for ip in (A, B, A, B, A, B)], set(), {100116}),
    ("two IPs, different accounts", [login(u, ip) for _ in range(6) for u, ip in (("a", A), ("b", B))],
     set(), {100116, 100111}),

    ("idor: single", [idor(1)], {100120}, {100121}),
    ("idor: probing", [idor(i) for i in range(1, 6)], {100121}, set()),
    ("idor: 4 is below the threshold", [idor(i) for i in range(1, 5)], set(), {100121}),
    ("idor: same account 8 times (stale bookmark)", [idor(1)] * 8, set(), {100121}),
    ("idor: 6 users, one mistake each", [idor(i, uid=i) for i in range(1, 7)], set(), {100121}),

    ("transfer: single", [transfer("negative_amount")], {100130}, {100131, 100132}),
    ("transfer: abuse", [transfer("negative_amount")] * 5, {100131}, set()),
    ("transfer: 4 is below the threshold", [transfer("over_limit")] * 4, set(), {100131}),
    ("transfer: 6 users, one refusal each", [transfer("over_limit", uid=i) for i in range(1, 7)], set(), {100131}),
    ("transfer: stealing", [transfer("not_owner", side="from")], {100132}, {100131}),
    ("transfer: not_owner counts in the correlation",
     [transfer("not_owner", side="from")] * 3 + [transfer("over_limit")] * 2, {100132, 100131}, set()),

    ("admin: attempt", [admin()] * 3, {100140, 100141}, set()),
    ("admin: 2 is below the threshold", [admin()] * 2, {100140}, {100141}),
    ("admin: 1 from each IP + 1", [admin(A), admin(B), admin(A)], set(), {100141}),
    ("admin: created from the CLI",
     [app("admin.access", "success", ip="-", user="root2", user_id=9, admin_action="create_admin_cli")],
     {100142}, {100140}),
    ("admin: success is silent",
     [app("admin.access", "success", user="root", user_id=1)] * 4, set(), {100140, 100141}),

    ("token: tampering", [token("invalid_token"), token("malformed_token"), token("revoked_token"),
                          token("malformed_token"), token("invalid_token")], {100150, 100151}, set()),
    ("token: 4 is below the threshold", [token("invalid_token")] * 4, {100150}, {100151}),
    ("token: expired sessions are harmless", [token("expired_token"), token("missing_token")] * 5,
     {100152}, {100150, 100151}),
    ("input validation", [app("input.validation", reason="schema_error", fields="username")], {100160}, set()),
    ("lifecycle", [app("app.lifecycle", "success", "startup")], {100170}, set()),

    ("sqli: plain", [web("/api/accounts?id=1' OR 1=1--")], {100210}, set()),
    ("sqli: encoded", [web("/api/accounts?id=1%27%20OR%201%3D1", 401)], {100210}, set()),
    ("sqli: union", [web("/x?q=1+UNION+ALL+SELECT+1,2")], {100210}, set()),
    ("sqli: time based", [web("/x?q=1;SELECT%20pg_sleep(5)")], {100210}, set()),
    ("xss: plain", [web("/x?q=<script>alert(1)</script>")], {100211}, set()),
    ("xss: encoded", [web("/x?q=%3Cimg%20src=x%20onerror%3Dalert(1)%3E")], {100211}, set()),
    ("traversal", [web("/../../etc/passwd")], {100212}, set()),
    ("traversal: encoded", [web("/%2e%2e%2fsecret")], {100212}, set()),
    ("sensitive file", [web("/.env")], {100212}, set()),
    ("scanner user agent", [web("/", 200, ua="sqlmap/1.8")], {100213}, set()),
    ("web attack campaign", [web("/.env"), web("/?q=<script>"), web("/?q=1' or 1=1"), web("/.git/HEAD"),
                             web("/", ua="Nikto/2.5")], {100214}, set()),
    ("web: normal URLs match no signature",
     [web(u, 200) for u in ("/api/accounts", "/api/accounts/12/transactions?limit=50", "/api/auth/me",
                            "/x?q=order+and+selection", "/x?name=O%27Brien", "/x?sort=updated",
                            "/x?q=caf%C3%A9%20au%20lait", "/x?once=1&online=true", "/x?q=50%25%20off",
                            "/x?note=salt+and+pepper", "/onboarding", "/x?d=2026-12-25T10%3A00%3A00Z")],
     set(), {100210, 100211, 100212, 100213, 100214, 100215}),
    ("scan: unknown paths", [web(f"/p{i}") for i in range(15)], {100220, 100221}, set()),
    ("scan: 14 is below the threshold", [web(f"/p{i}") for i in range(14)], {100220}, {100221}),
    ("scan: account 404s are not a scan", [web(f"/api/accounts/{i}") for i in range(20)], set(), {100220, 100221}),
    ("flood", [web("/health", 429)] * 20, {100230, 100231}, set()),
    ("flood: 19 is below the threshold", [web("/health", 429)] * 19, {100230}, {100231}),
    ("malformed request", [web("", 400)], {100216}, {100220}),
    ("server error", [web("/api/auth/login", 500)] * 5, {100250, 100251}, set()),
    ("server error: 4 is below the threshold", [web("/api/auth/login", 500)] * 4, {100250}, {100251}),
    ("unknown Host header", [web("/", 421)], {100240}, set()),

    ("docker: exec", [docker("container.exec", command="sh")], {100301}, set()),
    ("docker: process", [docker("container.process", command="nc -l")], {100302}, set()),
    ("docker: rogue", [docker("container.rogue", image="alpine", network="finguard_app-net")], {100303}, set()),
    ("docker: stop", [docker("container.stop", exit_code="137")], {100304}, set()),
    ("docker: monitor stopped", [docker("monitor.stop"), docker("monitor.start")], {100306, 100307}, set()),
    ("docker: start", [docker("container.start")], {100305}, set()),
]


# Evasion round (Phase 4): the same attacks, disguised. "evades" entries are KNOWN
# misses. They are asserted too, so docs/evaluation.md cannot drift from reality.
CASES += [
    ("evasion: SQL comments", [web("/x?q=1/**/UNION/**/SELECT/**/1")], {100210}, set()),
    ("evasion: encoded letters", [web("/x?q=1+%55NION+%53ELECT+1")], {100215}, set()),
    ("evasion: tab instead of space", [web("/x?q=1%09UNION%09SELECT%091")], {100210}, set()),
    ("evasion: newline instead of space", [web("/x?q=1%27%0aOR%0a1=1")], {100210}, set()),
    ("evasion: no spaces", [web("/x?q=1'||(select(1))||'")], {100210}, set()),
    ("evasion: double-encoded XSS", [web("/x?q=%253Cscript%253Ealert(1)")], {100215}, set()),
    ("evasion: rare XSS event", [web("/x?q=%22onpointerenter=alert(1)")], {100211}, set()),
    ("evasion: slash before XSS event", [web("/x?q=%3Cbody/onpageshow=alert(1)%3E")], {100211}, set()),
    ("evasion: double-encoded traversal", [web("/%252e%252e%252fetc")], {100215}, set()),
    ("evasion: backslash traversal", [web("/..%5c..%5cwindows")], {100212}, set()),
    ("evasion: padding that exhausts the regex", [web("/x?q=union" + "/**/" * 1500 + "x&b=1'+or+1=1")],
     {100210}, set()),
    ("evasion: payload after a long URL", [web("/x?q=" + "a" * 7500 + "'+or+1=1")], {100210}, set()),
    ("evasion: IDOR repeated on 4 accounts", [idor(i % 4) for i in range(12)], set(), {100131}),
    ("evades: browser user agent, one clean request", [web("/robots.txt", ua="Mozilla/5.0")], {100220}, {100213}),
    ("evades: 7 tries per hour on one account", [login()] * 7 + [login(ok=True)], {100112}, {100113, 100114}),
    ("evades: stuffing with 9 names from one IP", [login(f"s{i}") for i in range(9)], {100110}, {100115, 100111}),
]


def isolate(case_no: int, line: str) -> str:
    e = json.loads(line)
    if e.get("srcip", "-") != "-":  # "-": event without a request (CLI)
        e["srcip"] = f"10.9.{case_no}.{e['srcip'].rsplit('.', 1)[1]}"
    if e.get("user_id") is not None:
        e["user_id"] += case_no * 1000
    if "attempted_user" in e:
        e["attempted_user"] += f"_{case_no}"
    return json.dumps(e)


def run_shard(shard: list[tuple[int, tuple]]) -> dict[int, list[int]]:
    """Run several cases in one logtest session; return {case number: rule ids}."""
    lines = [isolate(no, line) for no, case in shard for line in case[1]]
    p = subprocess.run(["docker", "exec", "-i", MANAGER, "/var/ossec/bin/wazuh-logtest"],
                       input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=60)
    out = p.stdout + p.stderr
    ids = [int(i) for i in re.findall(r"\*\*Phase 3.*?\n\s+id: '(\d+)'", out, re.S)]
    if len(ids) != len(lines):  # results can no longer be matched to lines
        raise SystemExit(f"logtest: {len(lines)} lines in, {len(ids)} results out:\n{out[-800:]}")
    results, pos = {}, 0
    for no, case in shard:
        results[no] = ids[pos:pos + len(case[1])]
        pos += len(case[1])
    return results


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "-v"]
    verbose = "-v" in sys.argv
    cases = [(no, c) for no, c in enumerate(CASES, 1) if not args or args[0] in c[0]]
    shards = [s for s in (cases[i::4] for i in range(4)) if s]
    results: dict[int, list[int]] = {}
    with ThreadPoolExecutor(4) as pool:
        for part in pool.map(run_shard, shards):
            results.update(part)
    failed = 0
    for no, (name, _, want, avoid) in cases:
        fired = results[no]
        missing, wrong = sorted(want - set(fired)), sorted(avoid & set(fired))
        failed += bool(missing or wrong)
        print(f"  [{'FAIL' if missing or wrong else 'ok'}] {name}")
        if missing or wrong or verbose:
            print(f"         fired: {fired}; missing: {missing}; by mistake: {wrong}")
    print(f"\n{len(cases) - failed}/{len(cases)} rule tests passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
