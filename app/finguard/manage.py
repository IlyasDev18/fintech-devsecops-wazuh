"""Out-of-band admin tasks (there is deliberately NO API to create an admin).

    docker compose exec app python -m finguard.manage create-admin <username>

The password is read from the terminal (hidden) or, without a terminal, from
the first line of stdin. It is never taken from the command line, where it
would end up in the shell history and the process list.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import select

from .config import get_settings
from .db import SessionLocal, init_db
from .models import User
from .security import hash_password
from .security_log import EventType, Outcome, configure_logging, log_event

MIN_ADMIN_PASSWORD = 16


def _read_password() -> str:
    if sys.stdin.isatty():
        first = getpass.getpass("Admin password: ")
        if first != getpass.getpass("Repeat: "):
            sys.exit("Passwords do not match")
        return first
    return sys.stdin.readline().rstrip("\n")


def create_admin(username: str) -> int:
    username = username.lower()
    password = _read_password()
    if len(password) < MIN_ADMIN_PASSWORD:
        print(f"Admin password must be at least {MIN_ADMIN_PASSWORD} characters", file=sys.stderr)
        return 1
    init_db()
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.username == username)) is not None:
            print(f"User '{username}' already exists", file=sys.stderr)
            return 1
        user = User(username=username, password_hash=hash_password(password), role="admin")
        db.add(user)
        db.commit()
        # Tamper evidence: creating an admin is always visible in the SIEM feed.
        log_event(None, EventType.ADMIN_ACCESS, Outcome.SUCCESS, admin_action="create_admin_cli",
                  user=user.username, user_id=user.id, role=user.role, severity="high")
    print(f"Admin '{username}' created (id {user.id})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m finguard.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("create-admin", help="create an admin user").add_argument("username")
    args = parser.parse_args(argv)
    configure_logging(get_settings().log_file)
    if args.command == "create-admin":
        return create_admin(args.username)
    return 2


if __name__ == "__main__":
    sys.exit(main())
