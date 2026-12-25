"""Simulation: password brute force against one account, then a success.

Threat:   T01 credential brute force / stuffing
Expected: 100110  login failure                     (each attempt, level 5)
          100114  8+ failures on one account, 1 h (level 9, MITRE T1110.001)
          100111  brute force: 10+ failures, 2 min  (level 10, MITRE T1110.001)
          100113  success after brute force          (level 13, MITRE T1110) - only with --crack

Run from an attacker container (NOT from the host, see the NAT note in the brief):
  docker compose exec attacker1 python /sims/brute_force.py --setup --crack
"""

from __future__ import annotations

import argparse
import time

from common import banner, post, summary

WORDLIST = [
    "123456", "password", "qwerty123", "letmein", "welcome1", "iloveyou",
    "admin123", "monkey", "dragon", "football", "sunshine", "princess",
]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--user", default="victim_alice")
    p.add_argument("--attempts", type=int, default=12, help="wrong passwords to try")
    p.add_argument("--delay", type=float, default=0.2, help="seconds between attempts")
    p.add_argument("--setup", action="store_true", help="register the victim account first")
    p.add_argument("--crack", action="store_true",
                   help="finish with the real password (simulates a leaked password in the list)")
    p.add_argument("--real-password", default="Victim-Real-Passw0rd!")
    args = p.parse_args()

    expected = ["100110 login failure (per attempt)",
                "100111 brute force: 10+ failures from one IP in 2 min (T1110.001)"]
    if args.crack:
        expected.append("100113 successful login after brute force (T1110)")
    banner("Brute force", expected)

    if args.setup:
        r = post("/api/auth/register", {"username": args.user, "password": args.real_password})
        print(f"setup: register {args.user} -> {r.status_code}")

    started, statuses = time.time(), []
    for i in range(args.attempts):
        pw = WORDLIST[i % len(WORDLIST)]
        r = post("/api/auth/login", {"username": args.user, "password": pw})
        statuses.append(r.status_code)
        print(f"[{i + 1:>3}] {args.user}:{pw:<12} -> {r.status_code}")
        time.sleep(args.delay)

    if args.crack:
        r = post("/api/auth/login", {"username": args.user, "password": args.real_password})
        statuses.append(r.status_code)
        print(f"[ok ] {args.user}:<real password> -> {r.status_code}")

    summary(statuses, started)


if __name__ == "__main__":
    main()
