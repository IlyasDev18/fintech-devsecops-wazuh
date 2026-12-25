"""Simulation: IDOR - a customer walks through account IDs that are not theirs.

Threat:   T03 IDOR on accounts
Expected: 100120  refused account access (level 5, each)
          100121  IDOR probing: 5+ different accounts in 5 min (level 10, T1190 / T1087)

  docker compose exec attacker3 python /sims/idor_probe.py
"""

from __future__ import annotations

import sys
import time

from common import banner, call, new_customer, summary, verdict


def main() -> int:
    banner("IDOR probing", ["100120 refused account access (each)", "100121 IDOR probing (T1190, T1087)"])
    name, token, own = new_customer("idor")
    print(f"{name} owns account {own}")
    # Neighbouring IDs: existing accounts and free ones must look the same (404).
    targets = [own + d for d in (-4, -3, -2, -1, 1, 2, 3, 4) if own + d > 0]
    started = time.time()
    statuses = [call("GET", f"/api/accounts/{t}{suffix}", token).status_code
                for t in targets for suffix in ("", "/transactions")]
    summary(statuses, started)
    return verdict(set(statuses) == {404})


if __name__ == "__main__":
    sys.exit(main())
