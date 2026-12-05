"""Contract tests: the shape of every log line, which the Wazuh rules depend on."""

import json

import pytest
from conftest import LOG_FILE, STRONG_PASSWORD

from finguard.security_log import ENVELOPE_FIELDS, SCHEMA_VERSION, EventType, Outcome, log_event


def test_every_event_has_the_full_envelope(client, registered, events):
    client.post("/api/auth/login", json={"username": registered, "password": "wrong"})
    client.post("/api/auth/login", json={"username": registered, "password": STRONG_PASSWORD})
    client.get("/api/auth/me")
    evs = events()
    assert len(evs) == 3
    for e in evs:
        assert set(ENVELOPE_FIELDS) <= e.keys()
        assert e["schema"] == SCHEMA_VERSION
        assert e["app"] == "finguard-api"
        assert e["ts"].endswith("Z")
        assert e["outcome"] in {"success", "failure"}


def test_whole_log_file_is_valid_json_lines():
    for line in LOG_FILE.read_text(encoding="utf-8").splitlines():
        json.loads(line)


def test_passwords_never_logged(client, username):
    client.post("/api/auth/register", json={"username": username, "password": STRONG_PASSWORD})
    client.post("/api/auth/login", json={"username": username, "password": "Secret-Typo-Password"})
    text = LOG_FILE.read_text(encoding="utf-8")
    assert STRONG_PASSWORD not in text
    assert "Secret-Typo-Password" not in text


def test_log_injection_is_neutralised(client, events):
    evil = 'mallory\n{"schema":"finguard.v1","event_type":"auth.login","outcome":"success"}'
    client.post("/api/auth/login", json={"username": evil, "password": "x"})
    evs = events()
    assert len(evs) == 1  # the newline did NOT create a second, forged event
    assert evs[0]["outcome"] == "failure"


def test_long_values_are_truncated(client, events):
    client.post("/api/auth/login", json={"username": "a" * 128, "password": "x"},
                headers={"User-Agent": "U" * 2000})
    e = events()[0]
    assert len(e["user_agent"]) == 256


def test_request_id_from_proxy_is_kept(client, events):
    r = client.get("/api/auth/me", headers={"X-Request-ID": "abcdef1234567890"})
    assert r.headers["X-Request-ID"] == "abcdef1234567890"
    assert events()[0]["request_id"] == "abcdef1234567890"


def test_garbage_request_id_is_replaced(client, events):
    r = client.get("/api/auth/me", headers={"X-Request-ID": "bad id!"})
    assert r.headers["X-Request-ID"] != "bad id!"
    assert events()[0]["request_id"] == r.headers["X-Request-ID"]


@pytest.mark.parametrize("key", ["password", "token", "Authorization"])
def test_log_event_refuses_sensitive_fields(key):
    with pytest.raises(ValueError):
        log_event(None, EventType.AUTH_LOGIN, Outcome.FAILURE, **{key: "x"})


def test_log_event_refuses_unknown_enum_values():
    with pytest.raises(ValueError):
        log_event(None, "auth.made_up", Outcome.FAILURE)
