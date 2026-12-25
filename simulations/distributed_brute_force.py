"""Simulation: one account attacked from several IPs, each under the per-IP threshold.

Threat:   T01 credential brute force / stuffing
Expected: 100116  distributed brute force (level 11, T1110.001)
          NOT 100111 because of this script alone: 6 tries per IP is below 10

Run it from at least two attacker containers at the same time:
  for a in attacker1 attacker2; do
    docker compose exec -T $a python /sims/distributed_brute_force.py --user shared_victim &
  done; wait
"""

from __future__ import annotations

import argparse
import time

from common import banner, post, summary


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--user", default="shared_victim")
    p.add_argument("--attempts", type=int, default=6)
    args = p.parse_args()
    banner("Distributed brute force", ["100116 distributed brute force (T1110.001)"])
    started, statuses = time.time(), []
    for i in range(args.attempts):
        r = post("/api/auth/login", {"username": args.user, "password": f"guess-{i}"})
        statuses.append(r.status_code)
        time.sleep(0.5)
    summary(statuses, started)


if __name__ == "__main__":
    main()
