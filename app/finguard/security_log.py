"""Security event logging: the ONLY interface between the app and the SIEM.

The app never talks to Wazuh. It writes one JSON object per line to a file,
following the log format contract in docs/log-contract.md. The Wazuh rules
match these exact field names and values, so:

  * never rename a field or an enum value without bumping SCHEMA_VERSION
  * never add free-text values to event_type / outcome / reason
  * never log secrets (passwords, tokens) - enforced by FORBIDDEN_KEYS
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from enum import StrEnum
from logging.handlers import WatchedFileHandler
from pathlib import Path
from typing import Any

from starlette.requests import Request

SCHEMA_VERSION = "finguard.v1"
APP_NAME = "finguard-api"
MAX_STR = 256  # user-controlled strings are truncated to this length


class EventType(StrEnum):
    AUTH_LOGIN = "auth.login"
    AUTH_LOGOUT = "auth.logout"
    AUTH_REGISTER = "auth.register"
    AUTH_TOKEN = "auth.token"
    ACCOUNT_ACCESS = "account.access"
    TRANSFER_CREATE = "transfer.create"
    ADMIN_ACCESS = "admin.access"
    INPUT_VALIDATION = "input.validation"
    APP_LIFECYCLE = "app.lifecycle"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"


class Reason(StrEnum):
    NONE = ""
    # auth.login
    BAD_PASSWORD = "bad_password"
    UNKNOWN_USER = "unknown_user"
    ACCOUNT_LOCKED = "account_locked"
    RATE_LIMITED = "rate_limited"
    # auth.register
    DUPLICATE_USER = "duplicate_user"
    # auth.token
    MISSING_TOKEN = "missing_token"
    INVALID_TOKEN = "invalid_token"
    EXPIRED_TOKEN = "expired_token"
    MALFORMED_TOKEN = "malformed_token"
    REVOKED_TOKEN = "revoked_token"  # used after logout: possible stolen-token replay
    # account.access / transfer.create / admin.access
    NOT_OWNER = "not_owner"
    NOT_FOUND = "not_found"
    NEGATIVE_AMOUNT = "negative_amount"
    ZERO_AMOUNT = "zero_amount"
    OVER_LIMIT = "over_limit"
    INSUFFICIENT_FUNDS = "insufficient_funds"
    SAME_ACCOUNT = "same_account"
    DUPLICATE_REQUEST = "duplicate_request"
    FORBIDDEN_ROLE = "forbidden_role"
    UNAUTHENTICATED = "unauthenticated"
    # input.validation
    SCHEMA_ERROR = "schema_error"
    SUSPICIOUS_PATTERN = "suspicious_pattern"
    # app.lifecycle
    STARTUP = "startup"
    SHUTDOWN = "shutdown"


# Default link from each event type to a threat in docs/threat-model.md.
THREAT_IDS: dict[EventType, str] = {
    EventType.AUTH_LOGIN: "T01",
    EventType.AUTH_REGISTER: "T02",
    EventType.ACCOUNT_ACCESS: "T03",
    EventType.TRANSFER_CREATE: "T04",
    EventType.ADMIN_ACCESS: "T05",
    EventType.AUTH_TOKEN: "T06",
    EventType.INPUT_VALIDATION: "T07",
    EventType.APP_LIFECYCLE: "T10",
    EventType.AUTH_LOGOUT: "-",
}

# Fields present on every event (the contract test checks this list).
ENVELOPE_FIELDS = (
    "schema", "ts", "app", "event_type", "outcome", "reason", "severity",
    "srcip", "user", "user_id", "role", "method", "path", "status",
    "request_id", "user_agent", "threat_id",
)

# Extra fields that must never reach a log line.
FORBIDDEN_KEYS = frozenset(
    {"password", "new_password", "token", "access_token", "refresh_token",
     "secret", "authorization", "cookie"}
)

_logger = logging.getLogger("finguard.security")


def configure_logging(log_file: str | None) -> None:
    """Send security events to stdout (for humans) and to the contract file."""
    _logger.handlers.clear()
    _logger.setLevel(logging.INFO)
    _logger.propagate = False
    fmt = logging.Formatter("%(message)s")

    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(fmt)
    _logger.addHandler(stream)

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        # WatchedFileHandler reopens the file after an external logrotate.
        file_handler = WatchedFileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(fmt)
        _logger.addHandler(file_handler)


def _clean(value: Any) -> Any:
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, str):
        # NUL and lone surrogates are legal in Python and JSON escapes, but the
        # SIEM's decoder rejects or cuts such a line, which would hide the event.
        value = value[:MAX_STR].replace("\x00", "\ufffd")
        return value.encode("utf-8", "replace").decode("utf-8")
    return value


def _route_template(request: Request) -> str:
    """'/api/accounts/{id}' rather than '/api/accounts/1043'."""
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    return path or request.url.path


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def log_event(
    request: Request | None,
    event_type: EventType,
    outcome: Outcome,
    reason: Reason = Reason.NONE,
    *,
    status: int | None = None,
    severity: str | None = None,
    user: str | None = None,
    user_id: int | None = None,
    role: str | None = None,
    threat_id: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Write one security event. Returns the event (handy for tests)."""
    bad = FORBIDDEN_KEYS.intersection(k.lower() for k in extra)
    if bad:
        raise ValueError(f"refusing to log sensitive field(s): {sorted(bad)}")

    event_type = EventType(event_type)
    outcome = Outcome(outcome)

    # The authenticated user, if a dependency stored one on the request.
    state_user = getattr(request.state, "user", None) if request is not None else None
    if state_user is not None and user is None:
        user, user_id, role = state_user.username, state_user.id, state_user.role

    if request is not None:
        srcip = request.client.host if request.client else "-"
        method = request.method
        path = _route_template(request)
        request_id = getattr(request.state, "request_id", "-")
        user_agent = request.headers.get("user-agent", "-")
    else:
        srcip = method = path = request_id = user_agent = "-"

    event: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "ts": _utc_now(),
        "app": APP_NAME,
        "event_type": event_type,
        "outcome": outcome,
        "reason": Reason(reason),
        "severity": severity or ("info" if outcome is Outcome.SUCCESS else "warning"),
        "srcip": srcip,
        "user": user or "-",
        "user_id": user_id,
        "role": role or "-",
        "method": method,
        "path": path,
        "status": status,
        "request_id": request_id,
        "user_agent": user_agent,
        "threat_id": threat_id or THREAT_IDS.get(event_type, "-"),
    }
    for key, value in extra.items():
        if key in event:
            raise ValueError(f"extra field '{key}' would overwrite the envelope")
        event[key] = value

    event = {k: _clean(v) for k, v in event.items()}
    # json.dumps escapes newlines/quotes, so user input cannot forge a log line.
    _logger.info(json.dumps(event, ensure_ascii=True, separators=(",", ":"), default=str))
    return event
