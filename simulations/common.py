"""Shared helpers for the attack simulations."""

from __future__ import annotations

import os
import time
from collections import Counter

import requests

TARGET = os.getenv("TARGET", "https://172.28.10.10:8443").rstrip("/")
USER_AGENT = "finguard-sim/1.0"

session = requests.Session()
session.headers["User-Agent"] = USER_AGENT


def banner(name: str, expected: list[str]) -> None:
    print(f"=== {name} -> {TARGET}")
    print("Expected Wazuh alerts:")
    for line in expected:
        print(f"  - {line}")
    print()


def post(path: str, payload: dict) -> requests.Response:
    return session.post(f"{TARGET}{path}", json=payload, timeout=10)


def summary(statuses: list[int], started: float) -> None:
    counts = ", ".join(f"{code}x{n}" for code, n in sorted(Counter(statuses).items()))
    print(f"\nDone: {len(statuses)} requests in {time.time() - started:.1f}s ({counts})")
