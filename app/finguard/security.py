"""Password hashing (Argon2id) and JWT access tokens."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import secrets

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import get_settings

_hasher = PasswordHasher()  # Argon2id with library defaults

# Verified against when the username does not exist, so "unknown user" and
# "bad password" take about the same time (prevents user enumeration by timing).
_DUMMY_HASH = _hasher.hash("finguard-dummy-password-for-timing")

JWT_ALGORITHM = "HS256"
# Clock-skew tolerance for iat/exp. Needed in practice: the WSL2 clock was
# measured jumping BACKWARDS by 2.3 s, which made fresh tokens "not yet valid".
JWT_LEEWAY_SECONDS = 10


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def create_access_token(user_id: int, role: str, *, ttl: timedelta | None = None) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role,
        "iss": settings.jwt_issuer,
        "iat": int(now.timestamp()),
        "exp": int((now + (ttl if ttl is not None else timedelta(minutes=settings.jwt_ttl_minutes))).timestamp()),
        "jti": secrets.token_hex(16),  # lets logout revoke this one token
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Raises jwt.ExpiredSignatureError / jwt.DecodeError / jwt.InvalidTokenError."""
    settings = get_settings()
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[JWT_ALGORITHM],  # fixed list: blocks alg=none / alg confusion
        issuer=settings.jwt_issuer,
        options={"require": ["exp", "iat", "sub", "iss", "jti"]},
        leeway=JWT_LEEWAY_SECONDS,
    )
