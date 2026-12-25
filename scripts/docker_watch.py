#!/usr/bin/env python3
"""Container monitor (threat T10): writes Docker activity as JSON lines for the SIEM.

  scripts/docker_watch.py start | stop | status | run
  (scripts/install_services.sh makes it start on its own; then use systemctl)

Runs on the HOST and writes deploy/logs/docker/events.json (schema
finguard.docker.v1), which the Wazuh agent tails like any other contract log.
Why not Wazuh's own docker-listener: it needs the Docker socket inside the agent
container, and whoever controls that socket is root on the host (decision D-021).

  container.exec     a command was started with "docker exec" in a protected container
  container.process  a process that is not on the container's allowlist (polled)
  container.rogue    a container from outside the project joined a FinGuard network
  container.start / container.stop
  monitor.start / monitor.stop   this script itself: a stopped monitor is blind

Limits: a process that lives less than POLL_SECONDS can be missed, and the
attacker containers are not monitored (they are the lab's tool boxes).
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = ROOT / "deploy" / "logs" / "docker"
LOG_FILE = LOG_DIR / "events.json"
PID_FILE = LOG_DIR / "watch.pid"
PROJECT = "finguard"
LABEL = "com.docker.compose."
POLL_SECONDS = 5
MAX_LOG_BYTES = 10 * 1024 * 1024
PROTECTED = {"app", "nginx", "db", "wazuh-agent"}

# What normally runs in each container. Health checks are added from the image config.
ALLOWED = {
    "app": [r"(sh -c exec |\S*python\S* )?\S*uvicorn finguard\.main:app "],
    "nginx": [r"nginx: (master|worker) process", r"nginx -g daemon off;$", r"\S*sh \S*/docker-entrypoint\."],
    "db": [r"postgres(:|$)", r"\S*(ba)?sh \S*docker-entrypoint\.sh postgres"],
}
ALWAYS_ALLOWED = r"(\S*runc init$|\[.*\]$|.* <defunct>$)"

lock = threading.Lock()


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=20).stdout


def write(event_type: str, container: str, **extra) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    line = json.dumps({"schema": "finguard.docker.v1", "ts": now, "app": "docker-watch",
                       "event_type": event_type, "container": container,
                       **{k: str(v)[:256] for k, v in extra.items()}})
    with lock:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > MAX_LOG_BYTES:
            LOG_FILE.replace(LOG_FILE.with_suffix(".json.1"))
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


def health_command(container_id: str) -> str:
    """The health check exactly as Docker reports it in exec events."""
    try:
        test = json.loads(docker("inspect", "-f", "{{json .Config.Healthcheck.Test}}", container_id))
    except json.JSONDecodeError:
        return ""  # no health check, or the container is gone
    if not test:
        return ""
    return "/bin/sh -c " + test[1] if test[0] == "CMD-SHELL" else " ".join(test[1:])


health_cache: dict[str, str] = {}


def health(container_id: str) -> str:
    if container_id not in health_cache:
        health_cache[container_id] = health_command(container_id)
    return health_cache[container_id]


def handle(event: dict) -> None:
    kind, action = event.get("Type"), event.get("Action", "")
    actor = event.get("Actor", {})
    attrs = actor.get("Attributes", {})

    if kind == "network" and action == "connect" and attrs.get("name", "").startswith(PROJECT + "_"):
        info = docker("inspect", "-f", '{{.Name}}|{{.Config.Image}}|{{index .Config.Labels "'
                      + LABEL + 'project"}}', attrs.get("container", ""))
        # Already gone: still reported, with what is known.
        name, image, project = (info.strip().split("|") + ["", "", ""])[:3]
        if project != PROJECT:
            write("container.rogue", name.lstrip("/") or attrs.get("container", "")[:12],
                  image=image or "unknown", network=attrs["name"])
        return

    if kind != "container" or attrs.get(LABEL + "project") != PROJECT:
        return
    name, service = attrs.get("name", ""), attrs.get(LABEL + "service", "")
    if action.startswith("exec_start: ") and service in PROTECTED:
        command = action.removeprefix("exec_start: ").strip()
        if command != health(actor["ID"]).strip():
            write("container.exec", name, service=service, command=command)
    elif action == "start":
        write("container.start", name, service=service, image=attrs.get("image", ""))
    elif action == "die":
        write("container.stop", name, service=service, exit_code=attrs.get("exitCode", ""))


def is_expected(service: str, args: str, health_check: str) -> bool:
    if re.match(ALWAYS_ALLOWED, args) or any(re.match(p, args) for p in ALLOWED[service]):
        return True
    # The health check itself, or the program its shell started.
    return len(args) >= 10 and args in health_check


def poll_processes() -> None:
    reported: set[tuple[str, str]] = set()
    while True:
        alive: set[tuple[str, str]] = set()
        for row in docker("ps", "--no-trunc", "--filter", f"label={LABEL}project={PROJECT}", "--format",
                          '{{.ID}}|{{.Names}}|{{.Label "' + LABEL + 'service"}}').splitlines():
            cid, name, service = row.split("|")
            if service not in ALLOWED:
                continue
            for line in docker("top", cid, "-eo", "pid,args").splitlines()[1:]:
                pid, _, args = line.strip().partition(" ")
                args = args.strip()
                if is_expected(service, args, health(cid)):
                    continue
                alive.add((cid, pid))
                if (cid, pid) not in reported:
                    write("container.process", name, service=service, command=args)
        reported = alive  # a PID can be reused later
        time.sleep(POLL_SECONDS)


def guarded_poll() -> None:
    while True:
        try:
            poll_processes()
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            print(f"process poll failed, retrying: {exc}", file=sys.stderr, flush=True)
            time.sleep(POLL_SECONDS)


def on_stop(*_) -> None:
    # os._exit: the main thread may hold the write lock or be blocked reading events.
    threading.Thread(target=lambda: (write("monitor.stop", "-"), os._exit(0))).start()


def run() -> None:
    PID_FILE.write_text(str(os.getpid()))
    signal.signal(signal.SIGTERM, on_stop)
    write("monitor.start", "-")
    threading.Thread(target=guarded_poll, daemon=True).start()
    while True:  # "docker events" ends when the Docker daemon restarts
        with subprocess.Popen(["docker", "events", "--filter", "type=container", "--filter", "type=network",
                               "--format", "{{json .}}"], stdout=subprocess.PIPE, text=True) as p:
            for line in p.stdout:
                try:
                    handle(json.loads(line))
                except (subprocess.SubprocessError, OSError, ValueError, KeyError) as exc:
                    print(f"event skipped: {exc!r}", file=sys.stderr, flush=True)
        time.sleep(3)


def running_pid() -> int | None:
    try:
        pid = int(PID_FILE.read_text())
        # The PID may belong to another program after a reboot.
        return pid if b"docker_watch.py" in Path(f"/proc/{pid}/cmdline").read_bytes() else None
    except (OSError, ValueError):
        return None


def main() -> int:
    command = sys.argv[1] if len(sys.argv) == 2 else ""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    LOG_FILE.touch()  # the agent only notices new files every 64 s
    pid = running_pid()
    if command == "run":
        run()
    elif command == "start":
        if pid:
            print(f"already running (pid {pid})")
            return 0
        with (LOG_DIR / "watch.log").open("a") as out:
            p = subprocess.Popen([sys.executable, __file__, "run"], stdout=out, stderr=out,
                                 stdin=subprocess.DEVNULL, start_new_session=True)
        print(f"started (pid {p.pid}), writing {LOG_FILE}")
    elif command == "stop":
        if pid:
            os.kill(pid, signal.SIGTERM)  # "docker events" ends with its pipe
            for _ in range(30):
                if not running_pid():
                    break
                time.sleep(0.1)
        PID_FILE.unlink(missing_ok=True)
        print("stopped" if pid else "not running")
    elif command == "status":
        print(f"running (pid {pid})" if pid else "not running")
        return 0 if pid else 1
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
