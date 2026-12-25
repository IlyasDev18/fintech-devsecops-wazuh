"""Generate the local secrets used by deploy/docker-compose.yml (never committed).

Usage:  python3 scripts/init_secrets.py          # creates missing secrets only
        python3 scripts/init_secrets.py --force  # regenerates all of them
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

SECRETS_DIR = Path(__file__).resolve().parent.parent / "deploy" / "secrets"
SECRETS = {
    "db_password.txt": lambda: secrets.token_urlsafe(32),
    "jwt_secret.txt": lambda: secrets.token_urlsafe(48),
    "wazuh_enroll.txt": lambda: secrets.token_urlsafe(24),  # agent enrollment password
}


def main() -> None:
    force = "--force" in sys.argv
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    for name, make in SECRETS.items():
        path = SECRETS_DIR / name
        if path.exists() and not force:
            print(f"keep     {path}")
            continue
        path.write_text(make(), encoding="utf-8")
        print(f"created  {path}")
    # Modes are set by scripts/init_host.sh (folder 0700, files 0644).
    if force:
        print("NOTE: a new db_password only applies to a NEW database volume "
              "(docker compose down -v).")


if __name__ == "__main__":
    main()
