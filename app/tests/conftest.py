"""Test setup: SQLite + a temp log file, configured BEFORE the app is imported."""

import json
import os
import tempfile
import uuid
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="finguard-test-"))
LOG_FILE = _TMP / "app.json"
os.environ["DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["JWT_SECRET"] = "test-secret-" + "x" * 40
os.environ["LOG_FILE"] = str(LOG_FILE)
os.environ["LOGIN_LOCKOUT_THRESHOLD"] = "5"  # small, so the lockout test stays fast

from fastapi.testclient import TestClient  # noqa: E402

from finguard.main import app  # noqa: E402

STRONG_PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def events():
    """Return a function giving the events written since the test started."""
    start = LOG_FILE.stat().st_size if LOG_FILE.exists() else 0

    def _read() -> list[dict]:
        with LOG_FILE.open("r", encoding="utf-8") as f:
            f.seek(start)
            return [json.loads(line) for line in f if line.strip()]

    return _read


@pytest.fixture
def username() -> str:
    return "user_" + uuid.uuid4().hex[:10]


@pytest.fixture
def registered(client, username) -> str:
    r = client.post("/api/auth/register", json={"username": username, "password": STRONG_PASSWORD})
    assert r.status_code == 201
    return username


def login_token(client, username: str, password: str = STRONG_PASSWORD) -> str:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def only(events, event_type):
    matching = [e for e in events if e["event_type"] == event_type]
    assert len(matching) == 1, f"expected exactly one {event_type}, got {matching}"
    return matching[0]


@pytest.fixture
def customer(client, registered):
    """A registered customer: (username, auth headers, their account id)."""
    headers = bearer(login_token(client, registered))
    accounts = client.get("/api/accounts", headers=headers).json()
    return registered, headers, accounts[0]["id"]


@pytest.fixture
def other_customer(client):
    name = "other_" + uuid.uuid4().hex[:10]
    assert client.post("/api/auth/register", json={"username": name, "password": STRONG_PASSWORD}).status_code == 201
    headers = bearer(login_token(client, name))
    return name, headers, client.get("/api/accounts", headers=headers).json()[0]["id"]


@pytest.fixture
def admin_headers(client):
    from finguard.db import SessionLocal
    from finguard.models import User
    from finguard.security import hash_password

    name = "admin_" + uuid.uuid4().hex[:10]
    with SessionLocal() as db:
        db.add(User(username=name, password_hash=hash_password(STRONG_PASSWORD), role="admin"))
        db.commit()
    return bearer(login_token(client, name))
