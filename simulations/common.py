"""Shared helpers for the attack simulations."""

from __future__ import annotations

import os
import time
import uuid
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


def call(method: str, path: str, token: str | None = None, **kwargs) -> requests.Response:
    headers = kwargs.pop("headers", {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return session.request(method, f"{TARGET}{path}", headers=headers, timeout=10, **kwargs)


def new_customer(prefix: str) -> tuple[str, str, int]:
    """Register and log in a throwaway customer: (username, token, account id)."""
    name = f"{prefix}_{uuid.uuid4().hex[:8]}"
    password = uuid.uuid4().hex
    post("/api/auth/register", {"username": name, "password": password}).raise_for_status()
    r = post("/api/auth/login", {"username": name, "password": password})
    r.raise_for_status()
    token = r.json()["access_token"]
    return name, token, call("GET", "/api/accounts", token).json()[0]["id"]


def verdict(blocked: bool) -> int:
    """Exit code of a simulation: 0 = the app refused the attack."""
    print("BLOCKED: the app refused every attempt" if blocked else "NOT BLOCKED: an attempt succeeded!")
    return 0 if blocked else 1


def summary(statuses: list[int], started: float) -> None:
    counts = ", ".join(f"{code}x{n}" for code, n in sorted(Counter(statuses).items()))
    print(f"\nDone: {len(statuses)} requests in {time.time() - started:.1f}s ({counts})")
