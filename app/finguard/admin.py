"""Admin endpoints (threat T05, privilege escalation).

The role check uses the role stored in the DATABASE (loaded by
get_current_user), never the "role" claim of the token or anything the client
sends. Admins are created out of band with `python -m finguard.manage`.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .accounts import format_cents, iso_utc
from .auth import bearer_scheme, get_current_user
from .db import get_db
from .models import Transfer, User
from .security_log import EventType, Outcome, Reason, log_event

router = APIRouter(prefix="/api/admin", tags=["admin"])


def require_admin(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    try:
        user = get_current_user(request, creds, db)  # logs auth.token on a bad token
    except HTTPException:
        # Also record it as an admin probe, so privilege-escalation rules see it.
        log_event(request, EventType.ADMIN_ACCESS, Outcome.FAILURE, Reason.UNAUTHENTICATED, status=401)
        raise
    if user.role != "admin":
        log_event(request, EventType.ADMIN_ACCESS, Outcome.FAILURE, Reason.FORBIDDEN_ROLE,
                  status=403, severity="high")
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Forbidden")
    return user


class AdminUserResponse(BaseModel):
    id: int
    username: str
    role: str
    created_at: str


class AdminTransferResponse(BaseModel):
    id: int
    from_account_id: int
    to_account_id: int
    amount: str
    currency: str
    created_by: int
    created_at: str


@router.get("/users", response_model=list[AdminUserResponse])
def list_users(request: Request, limit: int = Query(100, ge=1, le=500),
               _admin: User = Depends(require_admin),
               db: Session = Depends(get_db)) -> list[AdminUserResponse]:
    users = db.scalars(select(User).order_by(User.id).limit(limit)).all()
    log_event(request, EventType.ADMIN_ACCESS, Outcome.SUCCESS, status=200,
              admin_action="list_users", result_count=len(users))
    return [AdminUserResponse(id=u.id, username=u.username, role=u.role, created_at=iso_utc(u.created_at))
            for u in users]


@router.get("/transfers", response_model=list[AdminTransferResponse])
def list_transfers(request: Request, limit: int = Query(100, ge=1, le=500),
                   _admin: User = Depends(require_admin),
                   db: Session = Depends(get_db)) -> list[AdminTransferResponse]:
    rows = db.scalars(select(Transfer).order_by(Transfer.id.desc()).limit(limit)).all()
    log_event(request, EventType.ADMIN_ACCESS, Outcome.SUCCESS, status=200,
              admin_action="list_transfers", result_count=len(rows))
    return [
        AdminTransferResponse(id=t.id, from_account_id=t.from_account_id, to_account_id=t.to_account_id,
                              amount=format_cents(t.amount_cents), currency=t.currency,
                              created_by=t.created_by, created_at=iso_utc(t.created_at))
        for t in rows
    ]
