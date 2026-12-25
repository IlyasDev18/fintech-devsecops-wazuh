"""Simulation: double-spend race - many parallel transfers from one account.

Threat:   T04 transfer tampering (race condition)
Control:  both account rows locked SELECT ... FOR UPDATE (app/finguard/transfers.py)
Expected: with a 1000.00 balance and 10 parallel transfers of 200.00,
          exactly 5 succeed (201), 5 fail insufficient_funds (422),
          final balance 0.00 - never negative.
          Wazuh: 100130 refused transfer (x5), then 100131 transfer abuse (level 10)

  docker compose exec attacker2 python /sims/race_transfer.py
"""

from __future__ import annotations

import concurrent.futures as cf
import sys
import uuid

import requests

from common import TARGET, banner, session

PASSWORD = "Race-Test-Passw0rd!"


def new_user() -> tuple[dict[str, str], int]:
    name = "race_" + uuid.uuid4().hex[:8]
    session.post(f"{TARGET}/api/auth/register", json={"username": name, "password": PASSWORD}, timeout=10)
    token = session.post(f"{TARGET}/api/auth/login", json={"username": name, "password": PASSWORD},
                         timeout=10).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    return headers, session.get(f"{TARGET}/api/accounts", headers=headers, timeout=10).json()[0]["id"]


def main(parallel: int = 10, amount: str = "200.00") -> int:
    banner("Double-spend race", ["100130 transfer refused (x5)", "100131 transfer abuse (T1565)"])
    (h_from, src), (h_to, dst) = new_user(), new_user()

    def attempt(_: int) -> int:
        with requests.Session() as s:  # one connection per thread = truly parallel
            s.headers["User-Agent"] = session.headers["User-Agent"]
            return s.post(f"{TARGET}/api/transfers", headers={**h_from, "Idempotency-Key": uuid.uuid4().hex},
                          json={"from_account_id": src, "to_account_id": dst, "amount": amount},
                          timeout=15).status_code

    with cf.ThreadPoolExecutor(parallel) as pool:
        codes = sorted(pool.map(attempt, range(parallel)))
    balance = session.get(f"{TARGET}/api/accounts/{src}", headers=h_from, timeout=10).json()["balance"]
    print(f"statuses: {codes}\nsender balance after: {balance}")
    ok = codes.count(201) == 5 and balance == "0.00"
    print("PASS: no double spend" if ok else "FAIL: balance or success count is wrong")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
