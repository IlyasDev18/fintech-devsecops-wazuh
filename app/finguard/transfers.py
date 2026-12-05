"""Transfers (threat T04: tampering, replay, race conditions; T03 on the source account).

Rules, all enforced on the server, each rejection logged with its own reason:
  negative_amount / zero_amount   amount must be > 0
  same_account                    source and destination must differ
  over_limit                      per-transfer and per-day limits
  duplicate_request               Idempotency-Key reused (replay)
  not_owner / not_found           source must belong to the caller; destination must exist
  insufficient_funds              no overdraft
Both account rows are locked (SELECT ... FOR UPDATE, in id order to avoid
deadlocks) so two parallel transfers cannot spend the same balance twice.
"""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .accounts import MAX_ID, format_cents, iso_utc
from .auth import get_current_user
from .config import get_settings
from .db import get_db
from .models import Account, Transfer, User
from .security_log import EventType, Outcome, Reason, log_event

router = APIRouter(prefix="/api/transfers", tags=["transfers"])

IdempotencyKey = Annotated[
    str, Header(alias="Idempotency-Key", min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
]


class TransferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    from_account_id: int = Field(ge=1, le=MAX_ID)
    to_account_id: int = Field(ge=1, le=MAX_ID)
    # Deliberately no gt=0 here: a negative amount must be logged as the business
    # reason negative_amount (an attack signal), not as a generic schema error.
    amount: Decimal = Field(max_digits=12, decimal_places=2)
    currency: Literal["EUR"] = "EUR"


class TransferResponse(BaseModel):
    id: int
    from_account_id: int
    to_account_id: int
    amount: str
    currency: str
    created_at: str
    from_balance_after: str


@router.post("", status_code=status.HTTP_201_CREATED, response_model=TransferResponse)
def create_transfer(
    body: TransferRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TransferResponse:
    settings = get_settings()
    context = {
        "amount": f"{body.amount:.2f}",
        "currency": body.currency,
        "from_account_id": body.from_account_id,
        "to_account_id": body.to_account_id,
        "idempotency_key": idempotency_key,
    }

    def reject(reason: Reason, http_status: int, detail: str, **extra) -> HTTPException:
        db.rollback()  # releases any row locks taken so far
        log_event(request, EventType.TRANSFER_CREATE, Outcome.FAILURE, reason,
                  status=http_status, **context, **extra)
        return HTTPException(http_status, detail)

    unprocessable = status.HTTP_422_UNPROCESSABLE_CONTENT

    if body.amount < 0:
        raise reject(Reason.NEGATIVE_AMOUNT, unprocessable, "Amount must be positive")
    if body.amount == 0:
        raise reject(Reason.ZERO_AMOUNT, unprocessable, "Amount must be positive")
    amount_cents = int(body.amount * 100)  # exact: at most 2 decimal places (validated)

    if body.from_account_id == body.to_account_id:
        raise reject(Reason.SAME_ACCOUNT, unprocessable, "Source and destination must differ")
    if amount_cents > settings.transfer_max_cents:
        raise reject(Reason.OVER_LIMIT, unprocessable, "Amount over the per-transfer limit",
                     limit="per_transfer")

    already = db.scalar(select(Transfer.id).where(Transfer.created_by == user.id,
                                                  Transfer.idempotency_key == idempotency_key))
    if already is not None:
        raise reject(Reason.DUPLICATE_REQUEST, status.HTTP_409_CONFLICT, "Duplicate request")

    # Lock both rows in a fixed order (deadlock-free), then re-check everything.
    locked = {
        a.id: a
        for a in db.scalars(
            select(Account)
            .where(Account.id.in_([body.from_account_id, body.to_account_id]))
            .order_by(Account.id)
            .with_for_update()
        )
    }
    source, dest = locked.get(body.from_account_id), locked.get(body.to_account_id)

    if source is None or source.owner_id != user.id:
        # Same answer for "not yours" and "does not exist": no account enumeration.
        reason = Reason.NOT_FOUND if source is None else Reason.NOT_OWNER
        raise reject(reason, status.HTTP_404_NOT_FOUND, "Account not found",
                     severity="high" if reason is Reason.NOT_OWNER else None, side="from")
    if dest is None:
        raise reject(Reason.NOT_FOUND, status.HTTP_404_NOT_FOUND, "Account not found", side="to")

    start_of_day = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    sent_today = db.scalar(
        select(func.coalesce(func.sum(Transfer.amount_cents), 0))
        .where(Transfer.created_by == user.id, Transfer.created_at >= start_of_day)
    )
    if sent_today + amount_cents > settings.daily_transfer_limit_cents:
        raise reject(Reason.OVER_LIMIT, unprocessable, "Daily transfer limit reached", limit="daily")

    if source.balance_cents < amount_cents:
        raise reject(Reason.INSUFFICIENT_FUNDS, unprocessable, "Insufficient funds")

    source.balance_cents -= amount_cents
    dest.balance_cents += amount_cents
    transfer = Transfer(from_account_id=source.id, to_account_id=dest.id, amount_cents=amount_cents,
                        currency=body.currency, created_by=user.id, idempotency_key=idempotency_key)
    db.add(transfer)
    try:
        db.commit()
    except IntegrityError:
        # Two requests with the same key raced past the check above: the unique
        # constraint lets only one through.
        raise reject(Reason.DUPLICATE_REQUEST, status.HTTP_409_CONFLICT, "Duplicate request") from None

    log_event(request, EventType.TRANSFER_CREATE, Outcome.SUCCESS, status=201,
              transfer_id=transfer.id, **context)
    return TransferResponse(
        id=transfer.id,
        from_account_id=source.id,
        to_account_id=dest.id,
        amount=format_cents(amount_cents),
        currency=transfer.currency,
        created_at=iso_utc(transfer.created_at),
        from_balance_after=format_cents(source.balance_cents),
    )
