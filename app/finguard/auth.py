"""Auth endpoints: register, login, logout, me. Every rejection is logged."""

from __future__ import annotations

import time

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db
from .models import Account, LoginThrottle, RevokedToken, User
from .security import create_access_token, decode_access_token, hash_password, verify_password
from .security_log import EventType, Outcome, Reason, log_event

router = APIRouter(prefix="/api/auth", tags=["auth"])
bearer_scheme = HTTPBearer(auto_error=False)

GENERIC_LOGIN_ERROR = "Invalid username or password"


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    # Deliberately loose: an attacker's odd usernames should be logged as
    # failed logins (attempted_user), not lost as validation errors.
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: int
    username: str
    role: str


@router.post("/register", status_code=status.HTTP_201_CREATED, response_model=UserResponse)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> UserResponse:
    username = body.username.lower()
    user = User(username=username, password_hash=hash_password(body.password), role="customer")
    db.add(user)
    try:
        db.flush()  # assigns user.id; the unique index fires here for a duplicate
        # Every customer gets one EUR account with demo money, in the same transaction.
        db.add(Account(owner_id=user.id, currency="EUR",
                       balance_cents=get_settings().opening_balance_cents))
        db.commit()
    except IntegrityError:
        db.rollback()
        # Accepted risk (see threat model T02): 409 reveals that the name exists.
        log_event(request, EventType.AUTH_REGISTER, Outcome.FAILURE, Reason.DUPLICATE_USER,
                  status=409, attempted_user=username)
        raise HTTPException(status.HTTP_409_CONFLICT, "Username not available") from None

    log_event(request, EventType.AUTH_REGISTER, Outcome.SUCCESS, status=201,
              user=user.username, user_id=user.id, role=user.role)
    return UserResponse(id=user.id, username=user.username, role=user.role)


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.scalar(select(User).where(User.username == body.username.lower()))

    if user is None:
        verify_password(None, body.password)  # same cost as a real check
        log_event(request, EventType.AUTH_LOGIN, Outcome.FAILURE, Reason.UNKNOWN_USER,
                  status=401, attempted_user=body.username)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)

    settings = get_settings()
    now = int(time.time())
    throttle = db.get(LoginThrottle, user.id)

    if throttle is not None and throttle.locked_until > now:
        # Locked: same cost and same answer as a bad password (no enumeration,
        # no oracle telling the attacker the lock is on). Even the right
        # password is refused until the lock expires.
        verify_password(user.password_hash, body.password)
        log_event(request, EventType.AUTH_LOGIN, Outcome.FAILURE, Reason.ACCOUNT_LOCKED,
                  status=401, attempted_user=body.username)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)

    if not verify_password(user.password_hash, body.password):
        if throttle is None:
            throttle = LoginThrottle(user_id=user.id, failures=0, window_start=now, locked_until=0)
            db.add(throttle)
        if now - throttle.window_start > settings.lockout_window_seconds:
            throttle.failures, throttle.window_start = 0, now
        throttle.failures += 1
        lock_now = throttle.failures >= settings.lockout_threshold
        if lock_now:
            throttle.locked_until = now + settings.lockout_seconds
            throttle.failures, throttle.window_start = 0, now
        db.commit()
        log_event(request, EventType.AUTH_LOGIN, Outcome.FAILURE, Reason.BAD_PASSWORD,
                  status=401, attempted_user=body.username,
                  severity="high" if lock_now else None, lockout_started=lock_now)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)

    if throttle is not None:
        db.delete(throttle)  # a success resets the counter
        db.commit()
    log_event(request, EventType.AUTH_LOGIN, Outcome.SUCCESS, status=200,
              user=user.username, user_id=user.id, role=user.role, attempted_user=body.username)
    return TokenResponse(access_token=create_access_token(user.id, user.role))


def _reject_token(request: Request, reason: Reason) -> HTTPException:
    log_event(request, EventType.AUTH_TOKEN, Outcome.FAILURE, reason, status=401)
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated",
                         headers={"WWW-Authenticate": "Bearer"})


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise _reject_token(request, Reason.MISSING_TOKEN)
    try:
        payload = decode_access_token(creds.credentials)
    except jwt.ExpiredSignatureError:
        raise _reject_token(request, Reason.EXPIRED_TOKEN) from None
    except jwt.DecodeError:
        raise _reject_token(request, Reason.MALFORMED_TOKEN) from None
    except jwt.InvalidTokenError:
        raise _reject_token(request, Reason.INVALID_TOKEN) from None

    if db.get(RevokedToken, str(payload["jti"])) is not None:
        raise _reject_token(request, Reason.REVOKED_TOKEN)

    try:
        user = db.get(User, int(payload["sub"]))
    except (TypeError, ValueError):
        user = None
    if user is None:
        raise _reject_token(request, Reason.INVALID_TOKEN)

    request.state.user = user  # later log_event calls pick up user/user_id/role
    request.state.token = payload
    return user


@router.get("/me", response_model=UserResponse)
def me(user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse(id=user.id, username=user.username, role=user.role)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, user: User = Depends(get_current_user),
           db: Session = Depends(get_db)) -> None:
    """Revoke the presented token (JWTs are stateless, so logout needs a denylist)."""
    payload = request.state.token
    now = int(time.time())
    db.execute(delete(RevokedToken).where(RevokedToken.expires_at < now))  # housekeeping
    db.add(RevokedToken(jti=str(payload["jti"]), expires_at=int(payload["exp"])))
    db.commit()
    log_event(request, EventType.AUTH_LOGOUT, Outcome.SUCCESS, status=204)
