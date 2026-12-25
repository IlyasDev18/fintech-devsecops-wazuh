"""Simulation: forged, altered and replayed session tokens.

Threat:   T06 token forgery / theft
Expected: 100150  rejected token (level 4, each)
          100151  token tampering: 5+ bad tokens from one IP in 2 min (level 10, T1550.001)

  docker compose exec attacker3 python /sims/token_tampering.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import time

from common import banner, call, new_customer, summary, verdict


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def main() -> int:
    banner("Token tampering", ["100150 rejected token (each)", "100151 token tampering (T1550.001)"])
    _, token, _ = new_customer("forger")
    header, payload, signature = token.split(".")
    admin_payload = b64(json.dumps({**json.loads(unb64(payload)), "sub": "1", "role": "admin"}).encode())
    none_header = b64(b'{"alg":"none","typ":"JWT"}')

    def signed(key: bytes) -> str:
        body = f"{header}.{admin_payload}"
        return f"{body}.{b64(hmac.new(key, body.encode(), hashlib.sha256).digest())}"

    attempts = {
        "payload changed, old signature": f"{header}.{admin_payload}.{signature}",
        "alg=none": f"{none_header}.{admin_payload}.",
        "signed with a weak key 'secret'": signed(b"secret"),
        "signed with an empty key": signed(b""),
        "garbage": "not-a-jwt",
    }
    started, statuses = time.time(), []
    for trick, forged in attempts.items():
        statuses.append(call("GET", "/api/auth/me", forged).status_code)
        print(f"  {trick:<34} -> {statuses[-1]}")
    call("POST", "/api/auth/logout", token)
    statuses.append(call("GET", "/api/auth/me", token).status_code)
    print(f"  {'stolen token replayed after logout':<34} -> {statuses[-1]}")
    summary(statuses, started)
    return verdict(set(statuses) == {401})


if __name__ == "__main__":
    sys.exit(main())
