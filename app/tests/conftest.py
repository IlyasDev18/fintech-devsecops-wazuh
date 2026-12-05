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
