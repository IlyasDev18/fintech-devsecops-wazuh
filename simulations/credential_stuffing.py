"""Simulation: credential stuffing - one leaked password for each of many usernames.

Threat:   T01 credential brute force / stuffing
Expected: 100115  10+ different usernames from one IP in 2 min (level 11, T1110.004)
          100113  success after a credential attack (level 12) - one leaked pair is valid

  docker compose exec attacker2 python /sims/credential_stuffing.py
"""

from __future__ import annotations

import time
import uuid

from common import banner, post, summary


def main() -> None:
    banner("Credential stuffing", ["100115 credential stuffing (T1110.004)",
                                   "100113 successful login after a credential attack (T1110)"])
    # One customer reused a password that is in the leak.
    victim, reused = f"reuser_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
    print(f"setup: register {victim} -> {post('/api/auth/register', {'username': victim, 'password': reused}).status_code}")

    leak = [(f"leaked_{uuid.uuid4().hex[:6]}", f"Summer20{i:02d}!") for i in range(12)] + [(victim, reused)]
    started, statuses = time.time(), []
    for user, password in leak:
        statuses.append(post("/api/auth/login", {"username": user, "password": password}).status_code)
        print(f"  {user} -> {statuses[-1]}")
        time.sleep(0.2)
    summary(statuses, started)


if __name__ == "__main__":
    main()
