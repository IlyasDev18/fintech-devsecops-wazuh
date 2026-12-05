"""Admin endpoints (T05): role from the database, every refusal logged."""

import io

from conftest import bearer, login_token, only

from finguard.security import create_access_token


def test_admin_can_list_users_and_transfers(client, admin_headers, events):
    assert client.get("/api/admin/users", headers=admin_headers).status_code == 200
    assert client.get("/api/admin/transfers", headers=admin_headers).status_code == 200
    actions = [e["admin_action"] for e in events() if e["event_type"] == "admin.access"]
    assert actions == ["list_users", "list_transfers"]


def test_customer_is_forbidden(client, customer, events):
    _, headers, _ = customer
    assert client.get("/api/admin/users", headers=headers).status_code == 403
    e = only(events(), "admin.access")
    assert (e["outcome"], e["reason"], e["status"], e["severity"], e["threat_id"]) == \
        ("failure", "forbidden_role", 403, "high", "T05")


def test_no_token_is_logged_as_admin_probe(client, events):
    assert client.get("/api/admin/users").status_code == 401
    evs = events()
    assert only(evs, "auth.token")["reason"] == "missing_token"
    assert only(evs, "admin.access")["reason"] == "unauthenticated"


def test_role_claim_in_token_is_not_trusted(client, customer, events):
    # A validly signed token that CLAIMS admin still gets 403: the role comes from the DB.
    _, headers, _ = customer
    me = client.get("/api/auth/me", headers=headers).json()
    token = create_access_token(me["id"], "admin")
    assert client.get("/api/admin/users", headers=bearer(token)).status_code == 403
    assert only(events(), "admin.access")["reason"] == "forbidden_role"


def test_manage_create_admin(client, monkeypatch, events):
    from finguard import manage

    monkeypatch.setattr("sys.stdin", io.StringIO("A-Long-Admin-Passw0rd!\n"))
    assert manage.main(["create-admin", "boss_cli"]) == 0
    e = only(events(), "admin.access")
    assert (e["admin_action"], e["user"], e["role"]) == ("create_admin_cli", "boss_cli", "admin")
    headers = bearer(login_token(client, "boss_cli", "A-Long-Admin-Passw0rd!"))
    assert client.get("/api/admin/users", headers=headers).status_code == 200


def test_manage_refuses_short_password(monkeypatch):
    from finguard import manage

    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert manage.main(["create-admin", "weak_admin"]) == 1
