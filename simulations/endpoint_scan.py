"""Simulation: wordlist scan for hidden endpoints (what gobuster / ffuf do).

Threat:   T07 / reconnaissance
Expected: 100220  unknown path (level 3, each)
          100221  15+ unknown paths from one IP in 1 min (level 10, T1595.003)

  docker compose exec attacker2 python /sims/endpoint_scan.py
"""

from __future__ import annotations

import sys
import time

from common import banner, call, summary, verdict

WORDS = ["docs", "redoc", "openapi.json", "admin", "login", "backup", "config", "debug", "test", "dev", "old",
         "metrics", "status", "server-status", "console", "graphql", "swagger", "api/v1", "api/v2", "api/users",
         "api/debug", "actuator", "uploads", "private", "internal"]


def main() -> int:
    banner("Endpoint scan", ["100220 unknown path (each)", "100221 endpoint scanning (T1595.003)"])
    started = time.time()
    statuses = [call("GET", f"/{w}").status_code for w in WORDS]
    summary(statuses, started)
    return verdict(set(statuses) == {404})


if __name__ == "__main__":
    sys.exit(main())
