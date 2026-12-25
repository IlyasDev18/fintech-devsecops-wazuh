"""Simulation: a customer tries to become or act as an admin.

Threat:   T05 privilege escalation
Expected: 100140  refused admin call (level 6, each)
          100141  3+ refused admin calls from one IP in 5 min (level 10, T1068)
          100160  register with role=admin refused as invalid input (level 3)

  docker compose exec attacker3 python /sims/privilege_escalation.py
"""

from __future__ import annotations

import sys
import time

from common import banner, call, new_customer, post, summary, verdict


def main() -> int:
    banner("Privilege escalation", ["100140 refused admin call (each)",
                                    "100141 privilege escalation attempt (T1068)",
                                    "100160 invalid input (mass assignment)"])
    _, token, _ = new_customer("climber")
    started = time.time()
    statuses = [post("/api/auth/register", {"username": "wannabe_admin", "password": "Wannabe-Admin-1!",
                                            "role": "admin"}).status_code]
    for path in ("/api/admin/users", "/api/admin/transfers"):
        statuses.append(call("GET", path, token).status_code)
        statuses.append(call("GET", path).status_code)
    summary(statuses, started)
    return verdict(statuses == [422, 403, 401, 403, 401])


if __name__ == "__main__":
    sys.exit(main())
