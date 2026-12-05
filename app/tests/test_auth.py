"""Behaviour tests: each rejection path is refused AND emits the contract event."""

from datetime import timedelta

from conftest import LOG_FILE, STRONG_PASSWORD, bearer, login_token, only

from finguard.security import create_access_token


def test_register_success(client, username, events):
    r = client.post("/api/auth/register", json={"username": username, "password": STRONG_PASSWORD})
    assert r.status_code == 201
    e = only(events(), "auth.register")
    assert (e["outcome"], e["status"], e["user"], e["threat_id"]) == ("success", 201, username, "T02")


def test_register_duplicate(client, registered, events):
    r = client.post("/api/auth/register", json={"username": registered, "password": STRONG_PASSWORD})
    assert r.status_code == 409
    e = only(events(), "auth.register")
    assert (e["outcome"], e["reason"], e["attempted_user"]) == ("failure", "duplicate_user", registered)


def test_register_weak_password_is_validation_event(client, username, events):
    r = client.post("/api/auth/register", json={"username": username, "password": "short"})
    assert r.status_code == 422
    e = only(events(), "input.validation")
    assert (e["reason"], e["status"], e["fields"]) == ("schema_error", 422, "password")
    assert "short" not in LOG_FILE.read_text(encoding="utf-8").splitlines()[-1]


def test_login_success(client, registered, events):
    r = client.post("/api/auth/login", json={"username": registered, "password": STRONG_PASSWORD})
    assert r.status_code == 200 and r.json()["access_token"]
    e = only(events(), "auth.login")
    assert (e["outcome"], e["user"], e["role"]) == ("success", registered, "customer")
    assert isinstance(e["user_id"], int)


def test_login_bad_password(client, registered, events):
    r = client.post("/api/auth/login", json={"username": registered, "password": "wrong-password"})
    assert r.status_code == 401
    e = only(events(), "auth.login")
    assert e["outcome"] == "failure"
    assert e["reason"] == "bad_password"
    assert e["attempted_user"] == registered
    assert e["user"] == "-" and e["user_id"] is None
    assert (e["severity"], e["threat_id"], e["path"]) == ("warning", "T01", "/api/auth/login")


def test_login_unknown_user_looks_identical_to_client(client, registered, events):
    bad_pw = client.post("/api/auth/login", json={"username": registered, "password": "nope"})
    unknown = client.post("/api/auth/login", json={"username": "ghost_user", "password": "nope"})
    assert bad_pw.status_code == unknown.status_code == 401
    assert bad_pw.json() == unknown.json()  # no user enumeration
    reasons = [e["reason"] for e in events() if e["event_type"] == "auth.login"]
    assert reasons == ["bad_password", "unknown_user"]  # but the SIEM sees the difference


def test_me_requires_token(client, events):
    assert client.get("/api/auth/me").status_code == 401
    assert only(events(), "auth.token")["reason"] == "missing_token"


def test_me_malformed_token(client, events):
    r = client.get("/api/auth/me", headers={"Authorization": "Bearer not-a-jwt"})
    assert r.status_code == 401
    assert only(events(), "auth.token")["reason"] == "malformed_token"


def test_me_expired_token(client, events):
    token = create_access_token(1, "customer", ttl=timedelta(seconds=-60))  # beyond the 10 s leeway
    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401
    assert only(events(), "auth.token")["reason"] == "expired_token"


def test_me_valid_token(client, registered):
    token = client.post("/api/auth/login", json={"username": registered, "password": STRONG_PASSWORD}).json()["access_token"]
    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200 and r.json()["username"] == registered


def test_register_opens_an_account_with_demo_balance(client, customer):
    _, headers, account_id = customer
    accounts = client.get("/api/accounts", headers=headers).json()
    assert accounts == [{"id": account_id, "currency": "EUR", "balance": "1000.00"}]


def test_register_cannot_choose_role(client, username, events):
    # Mass assignment (T05): extra="forbid" refuses the field instead of ignoring it.
    r = client.post("/api/auth/register",
                    json={"username": username, "password": STRONG_PASSWORD, "role": "admin"})
    assert r.status_code == 422
    assert only(events(), "input.validation")["fields"] == "role"


def test_lockout_after_repeated_failures(client, registered, events):
    # conftest sets LOGIN_LOCKOUT_THRESHOLD=5
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": registered, "password": "bad"}).status_code == 401
    # Even the RIGHT password is now refused, with the same generic answer.
    r = client.post("/api/auth/login", json={"username": registered, "password": STRONG_PASSWORD})
    assert r.status_code == 401
    assert r.json() == {"detail": "Invalid username or password"}
    logins = [e for e in events() if e["event_type"] == "auth.login"]
    assert [e["reason"] for e in logins] == ["bad_password"] * 5 + ["account_locked"]
    assert logins[4]["lockout_started"] is True and logins[4]["severity"] == "high"


def test_success_resets_failure_counter(client, registered):
    for _ in range(4):
        client.post("/api/auth/login", json={"username": registered, "password": "bad"})
    login_token(client, registered)  # resets
    for _ in range(4):
        client.post("/api/auth/login", json={"username": registered, "password": "bad"})
    login_token(client, registered)  # still not locked (4 < 5 since the reset)


def test_logout_revokes_the_token(client, registered, events):
    token = login_token(client, registered)
    r = client.post("/api/auth/logout", headers=bearer(token))
    assert r.status_code == 204
    assert client.get("/api/auth/me", headers=bearer(token)).status_code == 401
    evs = events()
    assert only(evs, "auth.logout")["user"] == registered
    assert [e["reason"] for e in evs if e["event_type"] == "auth.token"] == ["revoked_token"]


def test_token_with_alg_none_is_rejected(client, events):
    import base64
    import json

    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    forged = f'{b64({"alg": "none", "typ": "JWT"})}.{b64({"sub": "1", "role": "admin"})}.'
    assert client.get("/api/auth/me", headers=bearer(forged)).status_code == 401
    assert only(events(), "auth.token")["outcome"] == "failure"
