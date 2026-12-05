"""Accounts and history. Every object access is ownership-checked (threat T03, IDOR).

A customer asking for someone else's account gets the SAME 404 as for an
account that does not exist, so account IDs cannot be enumerated. The log
keeps the difference (reason not_owner vs not_found) for the SIEM.
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .auth import get_current_user
from .db import get_db
from .models import Account, Transfer, User
from .security_log import EventType, Outcome, Reason, log_event

router = APIRouter(prefix="/api/accounts", tags=["accounts"])

# Largest id a client may send: keeps out-of-range values out of the database driver.
MAX_ID = 2**31 - 1


def format_cents(cents: int) -> str:
    """1234 -> '12.34'. Money leaves the API as a string, never a float."""
    return str((Decimal(cents) / 100).quantize(Decimal("0.01")))


def iso_utc(value: datetime) -> str:
    # SQLite returns naive datetimes; every timestamp we store is UTC.
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class AccountResponse(BaseModel):
    id: int
    currency: str
    balance: str


class TransactionResponse(BaseModel):
    transfer_id: int
    direction: str  # "out" | "in"
    amount: str
    currency: str
    counterparty_account_id: int
    created_at: str


def _account_out(acc: Account) -> AccountResponse:
    return AccountResponse(id=acc.id, currency=acc.currency, balance=format_cents(acc.balance_cents))


def get_owned_account(request: Request, account_id: int, user: User, db: Session) -> Account:
    """Load an account the user owns, or log the rejection and raise 404."""
    acc = db.get(Account, account_id)
    if acc is None or acc.owner_id != user.id:
        reason = Reason.NOT_FOUND if acc is None else Reason.NOT_OWNER
        log_event(request, EventType.ACCOUNT_ACCESS, Outcome.FAILURE, reason,
                  status=404, target_account_id=account_id)
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Account not found")
    return acc


@router.get("", response_model=list[AccountResponse])
def list_accounts(request: Request, user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)) -> list[AccountResponse]:
    accounts = db.scalars(select(Account).where(Account.owner_id == user.id).order_by(Account.id)).all()
    log_event(request, EventType.ACCOUNT_ACCESS, Outcome.SUCCESS, status=200,
              target_account_id=None, result_count=len(accounts))
    return [_account_out(a) for a in accounts]


@router.get("/{account_id}", response_model=AccountResponse)
def get_account(request: Request, account_id: int = Path(ge=1, le=MAX_ID),
                user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> AccountResponse:
    acc = get_owned_account(request, account_id, user, db)
    log_event(request, EventType.ACCOUNT_ACCESS, Outcome.SUCCESS, status=200, target_account_id=acc.id)
    return _account_out(acc)


@router.get("/{account_id}/transactions", response_model=list[TransactionResponse])
def get_history(request: Request, account_id: int = Path(ge=1, le=MAX_ID),
                limit: int = Query(50, ge=1, le=200),
                user: User = Depends(get_current_user),
                db: Session = Depends(get_db)) -> list[TransactionResponse]:
    acc = get_owned_account(request, account_id, user, db)
    rows = db.scalars(
        select(Transfer)
        .where(or_(Transfer.from_account_id == acc.id, Transfer.to_account_id == acc.id))
        .order_by(Transfer.id.desc())
        .limit(limit)
    ).all()
    log_event(request, EventType.ACCOUNT_ACCESS, Outcome.SUCCESS, status=200,
              target_account_id=acc.id, result_count=len(rows))
    return [
        TransactionResponse(
            transfer_id=t.id,
            direction="out" if t.from_account_id == acc.id else "in",
            amount=format_cents(t.amount_cents),
            currency=t.currency,
            counterparty_account_id=t.to_account_id if t.from_account_id == acc.id else t.from_account_id,
            created_at=iso_utc(t.created_at),
        )
        for t in rows
    ]
