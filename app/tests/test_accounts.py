"""Accounts and history: ownership checks (T03, IDOR) and their log events."""

from conftest import only


def test_read_own_account(client, customer, events):
    _, headers, account_id = customer
    r = client.get(f"/api/accounts/{account_id}", headers=headers)
    assert r.status_code == 200 and r.json()["balance"] == "1000.00"
    e = only(events(), "account.access")
    assert (e["outcome"], e["target_account_id"], e["path"], e["threat_id"]) == \
        ("success", account_id, "/api/accounts/{account_id}", "T03")


def test_idor_other_users_account_is_404_and_logged_not_owner(client, customer, other_customer, events):
    _, headers, _ = customer
    _, _, victim_account = other_customer
    r = client.get(f"/api/accounts/{victim_account}", headers=headers)
    assert r.status_code == 404
    e = only(events(), "account.access")
    assert (e["outcome"], e["reason"], e["target_account_id"], e["status"]) == \
        ("failure", "not_owner", victim_account, 404)


def test_missing_account_looks_identical_to_someone_elses(client, customer, other_customer, events):
    _, headers, _ = customer
    _, _, victim_account = other_customer
    theirs = client.get(f"/api/accounts/{victim_account}", headers=headers)
    missing = client.get("/api/accounts/999999", headers=headers)
    assert theirs.status_code == missing.status_code == 404
    assert theirs.json() == missing.json()  # no account-id enumeration
    reasons = [e["reason"] for e in events() if e["event_type"] == "account.access"]
    assert reasons == ["not_owner", "not_found"]  # but the SIEM sees the difference


def test_idor_on_history(client, customer, other_customer, events):
    _, headers, _ = customer
    _, _, victim_account = other_customer
    assert client.get(f"/api/accounts/{victim_account}/transactions", headers=headers).status_code == 404
    e = only(events(), "account.access")
    assert (e["reason"], e["path"]) == ("not_owner", "/api/accounts/{account_id}/transactions")


def test_accounts_require_authentication(client, events):
    assert client.get("/api/accounts").status_code == 401
    assert only(events(), "auth.token")["reason"] == "missing_token"


def test_out_of_range_id_is_a_validation_error(client, customer, events):
    _, headers, _ = customer
    assert client.get("/api/accounts/99999999999999", headers=headers).status_code == 422
    assert only(events(), "input.validation")["fields"] == "account_id"


def test_history_shows_both_sides(client, customer, other_customer):
    _, headers, mine = customer
    _, other_headers, theirs = other_customer
    r = client.post("/api/transfers", headers={**headers, "Idempotency-Key": "hist-test-0001"},
                    json={"from_account_id": mine, "to_account_id": theirs, "amount": "12.50"})
    assert r.status_code == 201
    out = client.get(f"/api/accounts/{mine}/transactions", headers=headers).json()
    inc = client.get(f"/api/accounts/{theirs}/transactions", headers=other_headers).json()
    assert (out[0]["direction"], out[0]["amount"], out[0]["counterparty_account_id"]) == ("out", "12.50", theirs)
    assert (inc[0]["direction"], inc[0]["amount"], inc[0]["counterparty_account_id"]) == ("in", "12.50", mine)
