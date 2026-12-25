"""Simulation: transfer tampering - every trick the transfer endpoint must refuse.

Threat:   T04 transfer tampering
Expected: 100130  refused transfer (level 4, each)
          100132  moving money out of someone else's account (level 8, T1565)
          100131  transfer abuse: 5+ refusals by one user in 2 min (level 10, T1565)

  docker compose exec attacker3 python /sims/transfer_abuse.py
"""

from __future__ import annotations

import sys
import time
import uuid

from common import banner, call, new_customer, summary, verdict


def main() -> int:
    banner("Transfer abuse", ["100130 refused transfer (each)", "100132 stealing from another account (T1565)",
                              "100131 transfer abuse (T1565)"])
    _, _, victim_acc = new_customer("victim")
    name, token, own = new_customer("thief")
    print(f"{name} owns account {own}, target account {victim_acc}")

    def transfer(src: int, dst: int, amount: str) -> int:
        return call("POST", "/api/transfers", token, headers={"Idempotency-Key": uuid.uuid4().hex},
                    json={"from_account_id": src, "to_account_id": dst, "amount": amount}).status_code

    started = time.time()
    attempts = {
        "steal": transfer(victim_acc, own, "100.00"),
        "negative amount (reverse transfer)": transfer(own, victim_acc, "-100.00"),
        "zero": transfer(own, victim_acc, "0.00"),
        "over the limit": transfer(own, victim_acc, "999999.00"),
        "to itself": transfer(own, own, "10.00"),
        "more than the balance": transfer(own, victim_acc, "4000.00"),
    }
    for trick, code in attempts.items():
        print(f"  {trick:<36} -> {code}")
    balance = call("GET", f"/api/accounts/{own}", token).json()["balance"]
    print(f"balance afterwards: {balance}")
    summary(list(attempts.values()), started)
    return verdict(all(c in (404, 422) for c in attempts.values()) and balance == "1000.00")


if __name__ == "__main__":
    sys.exit(main())
