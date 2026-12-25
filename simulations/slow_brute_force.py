"""Simulation: brute force slow enough to stay under the fast detection rule.

Threat:   T01 credential brute force / stuffing
Expected: 100114  slow brute force: 8+ failures on one account in 1 hour (level 9)
          100113  the attacked account logs in (level 13, T1110 / T1078)
          NOT 100111: at one try every 15 s, at most 9 failures fall in its 2-minute
          window (threshold 10). It also stays under the app's lockout (15 failures
          in 15 min) and the Nginx limit, so the final login SUCCEEDS.
          In Phase 3 nothing above level 5 was raised: this was the known gap.

  docker compose exec attacker3 python /sims/slow_brute_force.py
"""

from __future__ import annotations

import argparse
import sys
import time
import uuid

from common import banner, post, session, summary


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--attempts", type=int, default=12)
    p.add_argument("--delay", type=float, default=15.0)
    args = p.parse_args()
    banner("Slow brute force", ["100114 slow brute force (T1110.001)", "100113 account compromised (T1110)"])
    user, password = f"slow_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
    post("/api/auth/register", {"username": user, "password": password}).raise_for_status()

    # New connection per try: Nginx closes idle ones after 15 s (keepalive_timeout).
    session.headers["Connection"] = "close"
    started, statuses = time.time(), []
    for i in range(args.attempts):
        statuses.append(post("/api/auth/login", {"username": user, "password": f"guess-{i}"}).status_code)
        time.sleep(args.delay)
    statuses.append(post("/api/auth/login", {"username": user, "password": password}).status_code)
    print(f"final login as {user} with the guessed password -> {statuses[-1]}")
    summary(statuses, started)
    return 0 if statuses[-1] == 200 else 1  # 0 = the attack reached its goal


if __name__ == "__main__":
    sys.exit(main())
