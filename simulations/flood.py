"""Simulation: a burst of requests above the rate limit (small on purpose).

Threat:   T12 request flooding
Expected: 100230  request refused by the rate limit (level 3, each)
          100231  20+ refused requests from one IP in 1 min (level 10, T1499)

  docker compose exec attacker1 python /sims/flood.py
"""

from __future__ import annotations

import concurrent.futures as cf
import sys
import time

import requests

from common import TARGET, USER_AGENT, banner, summary


def worker(count: int) -> list[int]:
    with requests.Session() as s:
        s.headers["User-Agent"] = USER_AGENT
        return [s.get(f"{TARGET}/health", timeout=10).status_code for _ in range(count)]


def main(workers: int = 10, each: int = 20) -> int:
    banner("Request flood", ["100230 refused by the rate limit (each)", "100231 request flood (T1499)"])
    started = time.time()
    with cf.ThreadPoolExecutor(workers) as pool:
        statuses = [code for codes in pool.map(worker, [each] * workers) for code in codes]
    summary(statuses, started)
    limited = statuses.count(429)
    print(f"{limited} of {len(statuses)} requests were refused by the rate limit")
    return 0 if limited >= 20 else 1


if __name__ == "__main__":
    sys.exit(main())
