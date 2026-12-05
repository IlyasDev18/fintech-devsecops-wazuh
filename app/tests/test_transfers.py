"""Transfers (T04): every business rule refuses AND logs its own reason."""

import uuid

import pytest
from conftest import only


def send(client, headers, src, dst, amount, key=None):
    key = key or uuid.uuid4().hex
    return client.post("/api/transfers", headers={**headers, "Idempotency-Key": key},
                       json={"from_account_id": src, "to_account_id": dst, "amount": amount})


def test_transfer_success_moves_money(client, customer, other_customer, events):
    _, headers, mine = customer
    _, other_headers, theirs = other_customer
    r = send(client, headers, mine, theirs, "250.75")
    assert r.status_code == 201
    assert r.json()["from_balance_after"] == "749.25"
    assert client.get(f"/api/accounts/{theirs}", headers=other_headers).json()["balance"] == "1250.75"
    e = only(events(), "transfer.create")
    assert (e["outcome"], e["status"], e["amount"], e["from_account_id"], e["to_account_id"]) == \
        ("success", 201, "250.75", mine, theirs)
    assert e["threat_id"] == "T04"


@pytest.mark.parametrize("amount, reason", [
    ("-50.00", "negative_amount"),
    ("0", "zero_amount"),
    ("5000.01", "over_limit"),
])
def test_amount_rules(client, customer, other_customer, events, amount, reason):
    _, headers, mine = customer
    _, _, theirs = other_customer
    assert send(client, headers, mine, theirs, amount).status_code == 422
    e = only(events(), "transfer.create")
    assert (e["outcome"], e["reason"], e["status"]) == ("failure", reason, 422)
    assert e["amount"] == f"{float(amount):.2f}"


def test_same_account(client, customer, events):
    _, headers, mine = customer
    assert send(client, headers, mine, mine, "10").status_code == 422
    assert only(events(), "transfer.create")["reason"] == "same_account"


def test_insufficient_funds(client, customer, other_customer, events):
    _, headers, mine = customer
    _, _, theirs = other_customer
    assert send(client, headers, mine, theirs, "1000.01").status_code == 422
    assert only(events(), "transfer.create")["reason"] == "insufficient_funds"


def test_daily_limit(client, customer, other_customer, events, monkeypatch):
    from dataclasses import replace

    from finguard import transfers

    _, headers, mine = customer
    _, _, theirs = other_customer
    assert send(client, headers, mine, theirs, "100").status_code == 201
    # Daily limit lowered to 150.00 for this test: 100 already sent + 60 > 150.
    small = replace(transfers.get_settings(), daily_transfer_limit_cents=15_000)
    monkeypatch.setattr(transfers, "get_settings", lambda: small)
    assert send(client, headers, mine, theirs, "60").status_code == 422
    assert send(client, headers, mine, theirs, "50").status_code == 201  # exactly 150: allowed
    reasons = [(e["reason"], e.get("limit")) for e in events() if e["event_type"] == "transfer.create"]
    assert reasons == [("", None), ("over_limit", "daily"), ("", None)]


def test_from_someone_elses_account_is_not_owner(client, customer, other_customer, events):
    _, headers, mine = customer
    _, _, theirs = other_customer
    r = send(client, headers, theirs, mine, "10")  # tries to pull money from the victim
    assert r.status_code == 404
    e = only(events(), "transfer.create")
    assert (e["reason"], e["side"], e["severity"]) == ("not_owner", "from", "high")


def test_to_missing_account(client, customer, events):
    _, headers, mine = customer
    assert send(client, headers, mine, 999999, "10").status_code == 404
    e = only(events(), "transfer.create")
    assert (e["reason"], e["side"]) == ("not_found", "to")


def test_replay_with_same_idempotency_key(client, customer, other_customer, events):
    _, headers, mine = customer
    _, _, theirs = other_customer
    assert send(client, headers, mine, theirs, "5", key="replay-key-0001").status_code == 201
    assert send(client, headers, mine, theirs, "5", key="replay-key-0001").status_code == 409
    reasons = [(e["outcome"], e["reason"]) for e in events() if e["event_type"] == "transfer.create"]
    assert reasons == [("success", ""), ("failure", "duplicate_request")]
    assert client.get(f"/api/accounts/{mine}", headers=headers).json()["balance"] == "995.00"


def test_idempotency_key_is_required(client, customer, other_customer, events):
    _, headers, mine = customer
    _, _, theirs = other_customer
    r = client.post("/api/transfers", headers=headers,
                    json={"from_account_id": mine, "to_account_id": theirs, "amount": "1"})
    assert r.status_code == 422
    assert only(events(), "input.validation")["fields"] == "Idempotency-Key"


@pytest.mark.parametrize("amount", ["1.001", "NaN", "Infinity", "1e400"])
def test_malformed_amounts_are_schema_errors(client, customer, other_customer, events, amount):
    _, headers, mine = customer
    _, _, theirs = other_customer
    assert send(client, headers, mine, theirs, amount).status_code == 422
    assert only(events(), "input.validation")["fields"] == "amount"


def test_extra_fields_rejected(client, customer, other_customer, events):
    _, headers, mine = customer
    _, _, theirs = other_customer
    r = client.post("/api/transfers", headers={**headers, "Idempotency-Key": uuid.uuid4().hex},
                    json={"from_account_id": mine, "to_account_id": theirs, "amount": "1", "fee": "-5"})
    assert r.status_code == 422
    assert only(events(), "input.validation")["fields"] == "fee"
