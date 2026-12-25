"""Simulation: brute force slow enough to stay under the detection threshold.

Threat:   T01 credential brute force / stuffing
Expected: 100110 per attempt, but NO correlation alert: this is the KNOWN GAP.
          At one try every 15 s, at most 9 failures fall in the 2-minute window of
          100111 (threshold 10). It also stays under the app's lockout (15 failures
          in 15 min) and the Nginx limit, so the final login succeeds with nothing
          above level 5 in the SIEM. Phase 4 closes the gap (reserved rule 100114).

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
    banner("Slow brute force", ["none above level 5 (known gap)"])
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
    return 0 if statuses[-1] == 200 else 1  # 0 = the gap was demonstrated


if __name__ == "__main__":
    sys.exit(main())
