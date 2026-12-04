"""Phase 1 endpoints: register, login, me. Every rejection is logged."""

from __future__ import annotations

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .db import get_db
from .models import User
from .security import create_access_token, decode_access_token, hash_password, verify_password
from .security_log import EventType, Outcome, Reason, log_event

router = APIRouter(prefix="/api/auth", tags=["auth"])
_bearer = HTTPBearer(auto_error=False)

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

    if not verify_password(user.password_hash, body.password):
        log_event(request, EventType.AUTH_LOGIN, Outcome.FAILURE, Reason.BAD_PASSWORD,
                  status=401, attempted_user=body.username)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, GENERIC_LOGIN_ERROR)

    log_event(request, EventType.AUTH_LOGIN, Outcome.SUCCESS, status=200,
              user=user.username, user_id=user.id, role=user.role, attempted_user=body.username)
    return TokenResponse(access_token=create_access_token(user.id, user.role))


def _reject_token(request: Request, reason: Reason) -> HTTPException:
    log_event(request, EventType.AUTH_TOKEN, Outcome.FAILURE, reason, status=401)
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated",
                         headers={"WWW-Authenticate": "Bearer"})


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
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

    try:
        user = db.get(User, int(payload["sub"]))
    except (TypeError, ValueError):
        user = None
    if user is None:
        raise _reject_token(request, Reason.INVALID_TOKEN)

    request.state.user = user  # later log_event calls pick up user/user_id/role
    return user


@router.get("/me", response_model=UserResponse)
def me(user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse(id=user.id, username=user.username, role=user.role)
