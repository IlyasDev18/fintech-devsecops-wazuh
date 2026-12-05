from __future__ import annotations

import re
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from . import accounts, admin, auth, transfers
from .config import get_settings
from .db import init_db
from .security_log import EventType, Outcome, Reason, configure_logging, log_event

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging(get_settings().log_file)
    init_db()
    log_event(None, EventType.APP_LIFECYCLE, Outcome.SUCCESS, Reason.STARTUP)
    yield
    log_event(None, EventType.APP_LIFECYCLE, Outcome.SUCCESS, Reason.SHUTDOWN)


app = FastAPI(
    title="FinGuard API",
    lifespan=lifespan,
    docs_url=None,  # no interactive docs in the deployed app
    redoc_url=None,
    openapi_url=None,
)
for _router in (auth.router, accounts.router, transfers.router, admin.router):
    app.include_router(_router)


@app.middleware("http")
async def request_context(request: Request, call_next):
    # Nginx sets X-Request-ID; accept it only if it looks like an ID.
    incoming = request.headers.get("x-request-id", "")
    request.state.request_id = incoming if _REQUEST_ID_RE.match(incoming) else uuid.uuid4().hex

    response = await call_next(request)
    response.headers["X-Request-ID"] = request.state.request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Log only field NAMES, never the submitted values.
    fields = sorted({".".join(str(p) for p in err.get("loc", ())[1:]) or "body"
                     for err in exc.errors()})
    log_event(request, EventType.INPUT_VALIDATION, Outcome.FAILURE, Reason.SCHEMA_ERROR,
              status=422, fields=",".join(fields))
    return JSONResponse(status_code=422, content={"detail": "Invalid request", "fields": fields})


@app.get("/health", include_in_schema=False)
def health() -> dict[str, str]:
    return {"status": "ok"}
