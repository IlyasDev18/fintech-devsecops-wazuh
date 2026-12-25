"""Simulation: classic web attack payloads and a scanner fingerprint.

Threat:   T07 injection, T13 Host header injection
Expected: 100210  SQL injection attempt (level 7, T1190)
          100211  XSS attempt (level 7, T1190)
          100212  path traversal / sensitive file probe (level 7, T1190 / T1083)
          100215  obfuscated URL: double encoding (level 7, T1027)
          100216  malformed request refused by Nginx (level 6, T1190)
          100213  scanner user agent (level 6, T1595.002)
          100214  web attack campaign: 5+ in 2 min (level 10)
          100240  unknown Host header (level 5)

  docker compose exec attacker1 python /sims/web_attack.py
"""

from __future__ import annotations

import sys
import time

from common import banner, call, summary, verdict

PROBES = [
    ("/search?q=%253Cscript%253Ealert(1)", {}),
    ("/static/%2e%2e%2f%2e%2e%2fetc/passwd", {}),  # above the root: Nginx answers 400
    ("/api/accounts?id=1' OR '1'='1", {}),
    ("/api/accounts?id=1 UNION SELECT username,password_hash FROM users", {}),
    ("/search?q=<script>alert(document.cookie)</script>", {}),
    ("/search?q=<img src=x onerror=alert(1)>", {}),
    ("/.env", {}),
    ("/.git/config", {}),
    ("/", {"User-Agent": "sqlmap/1.8.2#stable (https://sqlmap.org)"}),
    ("/", {"Host": "evil.example"}),
]


def main() -> int:
    banner("Web attacks", ["100210 SQL injection", "100211 XSS", "100212 path traversal / sensitive file",
                           "100215 obfuscated URL",
                           "100216 malformed request", "100213 scanner user agent", "100214 web attack campaign", "100240 unknown Host header"])
    started, statuses = time.time(), []
    for path, headers in PROBES:
        statuses.append(call("GET", path, headers=dict(headers)).status_code)
        print(f"  {path[:70]:<70} -> {statuses[-1]}")
    summary(statuses, started)
    return verdict(all(400 <= s < 500 for s in statuses))


if __name__ == "__main__":
    sys.exit(main())
