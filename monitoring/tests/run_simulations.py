#!/usr/bin/env python3
"""End-to-end detection test: run every attack, then check the alerts Wazuh raised.

  python3 monitoring/tests/run_simulations.py [--quick] [--report FILE]

attack container -> Nginx/TLS -> app -> log files -> agent -> manager -> alerts.json

Needs: the app stack (deploy/), the SIEM (monitoring/up.sh) and
scripts/docker_watch.py start. Independent attacks run in parallel from
different IPs, so they do not feed each other's counters. Takes ~1 min with
--quick and ~3.5 min in full: the slow brute force must outlast the 2-minute
window of the fast rule, otherwise it would prove nothing about the slow one.

Each scenario is checked for the rules it must raise AND the ones it must not,
and each attack script reports whether the app refused the attack.
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
MANAGER = "finguard-siem-wazuh.manager-1"
IPS = {"attacker1": "172.28.10.11", "attacker2": "172.28.10.12", "attacker3": "172.28.10.13",
       "customer": f"172.28.10.{random.randint(100, 250)}"}  # nosec B311 - test data
CORRELATIONS = {100111, 100113, 100114, 100115, 100116, 100117, 100121, 100131, 100141, 100151,
                100214, 100221, 100231, 100251}
ALERT_LEVEL = 9  # from here on, an analyst is expected to look


@dataclass
class Result:
    name: str
    threat: str
    source: str
    want: set[int]
    avoid: set[int]
    start: float = 0.0
    end: float = 0.0
    exit_code: int = 0
    output: str = ""
    alerts: list[dict] = field(default_factory=list)

    @property
    def fired(self) -> set[int]:
        return {int(a["rule"]["id"]) for a in self.alerts}

    @property
    def seconds_to_alert(self) -> float | None:
        """From the start of the attack to the first alert an analyst would act on."""
        seen = [a["_seen"] for a in self.alerts
                if a["rule"]["level"] >= ALERT_LEVEL and int(a["rule"]["id"]) in self.want]
        return min(seen) - self.start if seen else None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and self.want <= self.fired and not self.avoid & self.fired


class AlertStream:
    """Follows alerts.json from now on (tail -F survives the daily rotation)."""

    def __init__(self) -> None:
        self.alerts: list[dict] = []
        self.proc = subprocess.Popen(
            ["docker", "exec", MANAGER, "timeout", "600", "tail", "-n", "0", "-F", "/var/ossec/logs/alerts/alerts.json"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        threading.Thread(target=self._read, daemon=True).start()
        time.sleep(1)

    def _read(self) -> None:
        for line in self.proc.stdout:
            try:
                self.alerts.append({**json.loads(line), "_seen": time.time()})
            except json.JSONDecodeError:
                print(f"unreadable alert line: {line[:120]}", file=sys.stderr)

    def select(self, r: Result) -> list[dict]:
        """Alerts of one scenario: same source IP (or host alert), raised while it ran."""
        out = []
        for a in list(self.alerts):
            data = a.get("data", {})
            rule = int(a["rule"]["id"])
            if not r.start <= a["_seen"] <= r.end:
                continue
            if r.source in IPS:
                # attacker3 runs the slow brute force next to other attacks: keep
                # only login alerts for it.
                if "Slow" in r.name and data.get("event_type") != "auth.login":
                    continue
                if data.get("srcip") == IPS[r.source]:
                    out.append(a)
            elif 100300 <= rule < 100400:
                out.append(a)
        return out


def docker(*args: str, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def scenario(name: str, threat: str, source: str, script: str, want: set[int], avoid: set[int] = frozenset(),
             settle: float = 6.0) -> Result:
    r = Result(name, threat, source, set(want), set(avoid), start=time.time())
    if source == "customer":
        # A fresh IP per run: the counters of an earlier run (up to 5 min) must
        # not make normal use look like an attack.
        p = docker("run", "--rm", "--network", "finguard_attacker-net", "--ip", IPS[source],
                   "--label", "com.docker.compose.project=finguard", "--read-only", "--cap-drop", "ALL",
                   "-v", f"{ROOT}/simulations:/sims:ro",
                   "-v", f"{ROOT}/deploy/secrets/tls/ca.crt:/ca.crt:ro", "-e", "REQUESTS_CA_BUNDLE=/ca.crt",
                   "finguard/attacker:dev", "python", *script.split())
    else:
        p = docker("exec", f"finguard-{source}-1", "python", *script.split())
    r.exit_code, r.output = p.returncode, p.stdout + p.stderr
    time.sleep(settle)  # app -> file -> agent -> manager takes 1-3 s
    r.end = time.time()
    results.append(r)
    print(f"  ran {name} ({source}, exit {r.exit_code})", flush=True)
    return r


results: list[Result] = []


def lane1() -> None:
    a = "attacker1"
    scenario("Brute force, then success", "T01", a,
             f"/sims/brute_force.py --user bf_{int(time.time())} --setup --crack",
             {100114, 100111, 100113}, {100115, 100117})
    scenario("Web attacks", "T07 T13", a, "/sims/web_attack.py",
             {100210, 100211, 100212, 100213, 100214, 100215, 100216, 100240})


def lane2() -> None:
    a = "attacker2"
    scenario("Credential stuffing", "T01", a, "/sims/credential_stuffing.py", {100115, 100117}, {100111, 100113})
    scenario("Double-spend race", "T04", a, "/sims/race_transfer.py", {100130, 100131})
    scenario("Endpoint scan", "T07", a, "/sims/endpoint_scan.py", {100220, 100221})


def lane3() -> None:
    a = "attacker3"
    # One at a time: these share an IP, and each has its own correlation.
    scenario("IDOR probing", "T03", a, "/sims/idor_probe.py", {100120, 100121}, {100131, 100141, 100221})
    scenario("Transfer abuse", "T04", a, "/sims/transfer_abuse.py", {100130, 100132, 100131}, {100141, 100151})
    scenario("Privilege escalation", "T05", a, "/sims/privilege_escalation.py", {100140, 100141, 100160}, {100151})
    scenario("Token tampering", "T06", a, "/sims/token_tampering.py", {100150, 100151})


def customer_lane() -> None:
    scenario("Normal use (no attack)", "-", "customer", "/sims/smoke_test.py", {100112}, CORRELATIONS)


def slow_lane() -> None:
    scenario("Slow brute force, then success", "T01", "attacker3", "/sims/slow_brute_force.py",
             {100110, 100114, 100113}, {100111, 100115})


def distributed() -> None:
    user = f"shared_{int(time.time())}"
    threads = [threading.Thread(target=scenario, args=(
        f"Distributed brute force ({a})", "T01", a, f"/sims/distributed_brute_force.py --user {user}", set()))
        for a in ("attacker1", "attacker2")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # The alert carries the IP of the last attempt, so merge both sides into one result.
    parts = [r for r in results if r.name.startswith("Distributed")]
    for r in parts:
        results.remove(r)
    merged = Result("Distributed brute force", "T01", "attacker1", {100110, 100116}, set(),
                    min(r.start for r in parts), max(r.end for r in parts), max(r.exit_code for r in parts))
    merged.alerts = [a for a in stream.alerts if a.get("data", {}).get("attempted_user") == user]
    merged.source = "attacker1 + 2"
    results.append(merged)


def host_scenario(name: str, threat: str, want: set[int], action, settle: float = 8.0) -> None:
    r = Result(name, threat, "host", want, set(), start=time.time())
    try:
        action()
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        r.exit_code, r.output = 1, repr(exc)
    time.sleep(settle)
    r.end = time.time()
    results.append(r)
    print(f"  ran {name} (host, exit {r.exit_code})", flush=True)


def checked(*args: str) -> None:
    p = docker(*args)
    if p.returncode:
        raise RuntimeError(p.stderr.strip())


def change_file() -> None:
    canary = ROOT / "app" / "finguard" / "fim_canary.tmp"  # never an existing file
    with canary.open("x") as f:
        f.write("added by run_simulations.py\n")
    try:
        time.sleep(2)
        with canary.open("a") as f:
            f.write("modified\n")
        time.sleep(2)
    finally:
        canary.unlink()


def truncate_log() -> None:
    """Remove the last line of a contract log, as an intruder hiding a trace; then put it back."""
    log = ROOT / "deploy" / "logs" / "docker" / "events.json"
    raw = log.read_bytes()
    cut = raw.rstrip(b"\n").rfind(b"\n") + 1
    with log.open("r+b") as f:
        f.truncate(cut)
    try:
        time.sleep(8)  # the agent checks every 5 s
    finally:
        with log.open("ab") as f:
            f.write(raw[cut:])


def host_lane() -> None:
    host_scenario("File added, changed, deleted in the app", "T10", {100310}, change_file)
    host_scenario("Shell command inside the app container", "T10", {100301},
                  lambda: checked("exec", "finguard-app-1", "id"))
    host_scenario("Unexpected process in the app container", "T10", {100302},
                  lambda: checked("exec", "-d", "finguard-app-1", "python", "-c", "import time; time.sleep(12)"))
    host_scenario("Foreign container on the internal network", "T10", {100303},
                  lambda: checked("run", "--rm", "--network", "finguard_app-net", "alpine:3", "true"))
    host_scenario("Log truncated to hide a trace", "T11", {100320}, truncate_log)


def preflight() -> None:
    names = docker("ps", "--format", "{{.Names}}").stdout.split()
    needed = [MANAGER, "finguard-app-1", "finguard-nginx-1", "finguard-wazuh-agent-1",
              *(f"finguard-{a}-1" for a in IPS if a != "customer")]
    missing = [n for n in needed if n not in names]
    if missing:
        sys.exit(f"not running: {', '.join(missing)}")
    if subprocess.run([sys.executable, ROOT / "scripts" / "docker_watch.py", "status"],
                      stdout=subprocess.DEVNULL).returncode:
        sys.exit("the container monitor is not running: scripts/docker_watch.py start")
    for _ in range(20):  # a restarted agent needs up to a minute
        agents = docker("exec", MANAGER, "/var/ossec/bin/agent_control", "-l").stdout
        if any("finguard-docker-host" in line and "Active" in line for line in agents.splitlines()):
            return
        time.sleep(3)
    sys.exit("the Wazuh agent is not connected to the manager")


def pipeline_delays(since: float) -> list[float]:
    """Seconds between the app writing an event and Wazuh raising its alert."""
    out, seen = [], set()
    for a in stream.alerts:
        ts = a.get("data", {}).get("ts", "")
        if ts.endswith("Z"):  # app and container feeds: millisecond timestamps
            # A truncated log is read again from the start: count each event once.
            if datetime.fromisoformat(ts).timestamp() < since or a.get("full_log") in seen:
                continue
            seen.add(a.get("full_log"))
            raised = datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
            out.append((raised - datetime.fromisoformat(ts)).total_seconds())
    return out


def report(path: Path, started: float) -> None:
    rows = ["# Detection results", "",
            f"Generated by `monitoring/tests/run_simulations.py` on {time.strftime('%Y-%m-%d %H:%M')} "
            f"({time.time() - started:.0f} s). Every row is a live run through the whole chain.", "",
            "| Scenario | Threat | From | Alerts raised (rule x count, highest level first) | MITRE | First alert after | Result |",
            "|---|---|---|---|---|---|---|"]
    for r in results:
        rules: dict[int, list] = {}
        mitre: set[str] = set()
        for a in r.alerts:
            rid = int(a["rule"]["id"])
            if rid in r.want or a["rule"]["level"] >= 7:
                rules.setdefault(rid, [a["rule"]["level"], 0])[1] += 1
                mitre |= set(a["rule"].get("mitre", {}).get("id", []))
        fired = ", ".join(f"{i} x{n} (L{lvl})" for i, (lvl, n) in sorted(rules.items(), key=lambda x: -x[1][0]))
        verdict = "FAILED" if not r.ok else "no false alarm" if r.threat == "-" else "detected"
        delay = f"{r.seconds_to_alert:.0f} s" if r.seconds_to_alert is not None else "-"
        rows.append(f"| {r.name} | {r.threat} | {r.source} | {fired or '-'} | "
                    f"{', '.join(sorted(mitre)) or '-'} | {delay} | {verdict} |")
    delays = pipeline_delays(started)
    rows += ["", f"Delay between an event and its alert, over {len(delays)} alerts: median "
                 f"{statistics.median(delays):.1f} s, slowest {max(delays):.1f} s.",
             "", "\"First alert after\" counts from the start of the attack to the first expected alert of "
                 f"level {ALERT_LEVEL} or higher."]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    print(f"report: {path}")


def main() -> int:
    global stream
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--quick", action="store_true", help="skip the slow brute force")
    p.add_argument("--report", type=Path)
    args = p.parse_args()
    preflight()
    started = time.time()
    stream = AlertStream()

    lanes = [threading.Thread(target=f) for f in (customer_lane, lane1, lane2, lane3, host_lane)]
    slow = threading.Thread(target=slow_lane)
    if not args.quick:
        slow.start()
    for t in lanes:
        t.start()
    for t in lanes:
        t.join()
    # These need attacker1 and attacker2 to be free; the flood goes last because
    # it uses up attacker1's rate limit.
    distributed()
    scenario("Request flood", "T12", "attacker1", "/sims/flood.py", {100230, 100231})
    if not args.quick:
        slow.join()
    stream.proc.terminate()

    results.sort(key=lambda r: r.start)
    print()
    for r in results:
        if r.source in IPS or r.source == "host":
            r.alerts = stream.select(r)
        print(f"[{'ok' if r.ok else 'FAIL'}] {r.name}: {sorted(r.fired)}")
        if not r.ok:
            print(f"     exit code {r.exit_code}, missing {sorted(r.want - r.fired)}, "
                  f"by mistake {sorted(r.avoid & r.fired)}\n     {r.output[-600:]}")
    good = sum(r.ok for r in results)
    delays = pipeline_delays(started)
    print(f"\nevent-to-alert delay: median {statistics.median(delays):.1f}s, "
          f"max {max(delays):.1f}s, n={len(delays)}")
    print(f"{good}/{len(results)} scenarios behaved as expected in {time.time() - started:.0f}s")
    if args.report:
        report(args.report, started)
    return 0 if good == len(results) and results else 1


if __name__ == "__main__":
    sys.exit(main())
