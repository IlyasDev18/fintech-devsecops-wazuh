"""Settings read from the environment. Secrets come from files (Docker secrets)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from sqlalchemy.engine import URL, make_url


def _secret(name: str) -> str | None:
    """Read NAME_FILE (preferred, Docker secret) or NAME (dev/tests only)."""
    file_path = os.getenv(f"{name}_FILE")
    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise RuntimeError(f"{name}_FILE points to a missing file: {file_path}")
        return path.read_text(encoding="utf-8").strip()
    return os.getenv(name)


@dataclass(frozen=True)
class Settings:
    database_url: URL
    jwt_secret: str
    jwt_issuer: str
    jwt_ttl_minutes: int
    log_file: str | None


@lru_cache
def get_settings() -> Settings:
    raw_url = os.getenv("DATABASE_URL")
    if raw_url:
        database_url = make_url(raw_url)
    else:
        password = _secret("DB_PASSWORD")
        if not password:
            raise RuntimeError("DB_PASSWORD_FILE (or DATABASE_URL) must be set")
        database_url = URL.create(
            "postgresql+psycopg",
            username=os.getenv("DB_USER", "finguard"),
            password=password,
            host=os.getenv("DB_HOST", "db"),
            port=int(os.getenv("DB_PORT", "5432")),
            database=os.getenv("DB_NAME", "finguard"),
        )

    jwt_secret = _secret("JWT_SECRET")
    if not jwt_secret or len(jwt_secret) < 32:
        raise RuntimeError("JWT_SECRET_FILE must contain a secret of at least 32 characters")

    return Settings(
        database_url=database_url,
        jwt_secret=jwt_secret,
        jwt_issuer=os.getenv("JWT_ISSUER", "finguard"),
        jwt_ttl_minutes=int(os.getenv("JWT_TTL_MINUTES", "15")),
        log_file=os.getenv("LOG_FILE", "/var/log/finguard/app.json") or None,
    )
