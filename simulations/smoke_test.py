"""Functional smoke test through Nginx (NOT an attack). Used after a deploy and in CI.

Exercises every endpoint once, including the main rejections, and checks the
HTTP answers. scripts/check_log_contract.py then checks the log lines.

  docker compose exec attacker1 python /sims/smoke_test.py
"""

from __future__ import annotations

import concurrent.futures as cf
import sys
import uuid

import requests

from common import TARGET, USER_AGENT, session

FAILURES: list[str] = []
PASSWORD = "Smoke-Test-Passw0rd!"


def check(name: str, response, expected: int) -> None:
    ok = response.status_code == expected
    print(f"  [{'ok' if ok else 'FAIL'}] {name}: {response.status_code} (expected {expected})")
    if not ok:
        FAILURES.append(name)


def call(method: str, path: str, token: str | None = None, **kwargs):
    headers = kwargs.pop("headers", {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return session.request(method, f"{TARGET}{path}", headers=headers, timeout=10, **kwargs)


def new_user() -> tuple[str, str, int]:
    name = "smoke_" + uuid.uuid4().hex[:8]
    check(f"register {name}", call("POST", "/api/auth/register", json={"username": name, "password": PASSWORD}), 201)
    r = call("POST", "/api/auth/login", json={"username": name, "password": PASSWORD})
    check(f"login {name}", r, 200)
    token = r.json()["access_token"]
    accounts = call("GET", "/api/accounts", token)
    check("list accounts", accounts, 200)
    return name, token, accounts.json()[0]["id"]


def transfer(token: str, src: int, dst: int, amount: str, key: str | None = None):
    return call("POST", "/api/transfers", token, json={"from_account_id": src, "to_account_id": dst, "amount": amount},
                headers={"Idempotency-Key": key or uuid.uuid4().hex})


def parallel_failures(count: int = 5) -> list[int]:
    """Wrong passwords at the same moment on a fresh account (needs PostgreSQL to matter)."""
    name = "smoke_" + uuid.uuid4().hex[:8]
    call("POST", "/api/auth/register", json={"username": name, "password": PASSWORD})

    def attempt(_: int) -> int:
        with requests.Session() as s:
            s.headers["User-Agent"] = USER_AGENT
            return s.post(f"{TARGET}/api/auth/login", json={"username": name, "password": "wrong"},
                          timeout=15).status_code

    with cf.ThreadPoolExecutor(count) as pool:
        return list(pool.map(attempt, range(count)))


def main() -> int:
    print(f"=== Smoke test -> {TARGET}")
    check("health (via nginx)", call("GET", "/nginx-health"), 200)
    _, alice, alice_acc = new_user()
    _, bob, bob_acc = new_user()

    check("me", call("GET", "/api/auth/me", alice), 200)
    check("own account", call("GET", f"/api/accounts/{alice_acc}", alice), 200)
    check("IDOR: bob's account", call("GET", f"/api/accounts/{bob_acc}", alice), 404)
    check("transfer ok", transfer(alice, alice_acc, bob_acc, "25.00", key="smoke-" + uuid.uuid4().hex), 201)
    check("history", call("GET", f"/api/accounts/{alice_acc}/transactions", alice), 200)
    check("negative amount", transfer(alice, alice_acc, bob_acc, "-50.00"), 422)
    check("over limit", transfer(alice, alice_acc, bob_acc, "999999.00"), 422)
    check("steal from bob", transfer(alice, bob_acc, alice_acc, "10.00"), 404)
    key = "smoke-replay-" + uuid.uuid4().hex[:8]
    transfer(alice, alice_acc, bob_acc, "1.00", key=key)
    check("replay", transfer(alice, alice_acc, bob_acc, "1.00", key=key), 409)
    check("admin as customer", call("GET", "/api/admin/users", alice), 403)
    check("admin without token", call("GET", "/api/admin/users"), 401)
    check("bad token", call("GET", "/api/auth/me", "not-a-jwt"), 401)
    check("logout", call("POST", "/api/auth/logout", alice), 204)
    check("token after logout", call("GET", "/api/auth/me", alice), 401)
    check("bob still fine", call("GET", f"/api/accounts/{bob_acc}", bob), 200)

    check("NUL byte in username", call("POST", "/api/auth/login", json={"username": "a\x00b", "password": "x"}), 401)
    codes = parallel_failures()
    print(f"  [{'ok' if set(codes) == {401} else 'FAIL'}] parallel wrong passwords: {codes} (expected all 401)")
    if set(codes) != {401}:
        FAILURES.append("parallel wrong passwords")

    print(f"\n{'FAILED: ' + ', '.join(FAILURES) if FAILURES else 'All smoke checks passed'}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
