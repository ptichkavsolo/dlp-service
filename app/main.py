from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import settings
from app.detector.stub import decide_fragments

bearer_scheme = HTTPBearer(auto_error=False)


class Fragment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1)
    text: str


class CheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str = Field(min_length=1)
    fragments: list[Fragment] = Field(min_length=1)


class ResultFragment(BaseModel):
    id: str
    text: str


class Incident(BaseModel):
    detected: bool
    entity_counts: dict[str, int]


class Done(BaseModel):
    request_id: str
    status: Literal["done"] = "done"
    verdict: Literal["allow", "mask", "block"]
    fragments: list[ResultFragment]
    incident: Incident
    expires_at: str


class Pending(BaseModel):
    request_id: str
    status: Literal["pending"] = "pending"


class Failed(BaseModel):
    request_id: str
    status: Literal["failed"] = "failed"
    error: dict[str, str]
    expires_at: str


DATABASE_PATH = Path(settings.DLP_DATABASE_PATH)


def _connection() -> sqlite3.Connection:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def _init_database() -> None:
    with _connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS checks (
                principal TEXT NOT NULL,
                request_id TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                result_json TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                PRIMARY KEY (principal, request_id)
            )
            """
        )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _authenticate(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> str:
    configured_token = settings.DLP_SERVICE_TOKEN
    if not configured_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "DLP_NOT_CONFIGURED", "message": "Service authentication is not configured"},
        )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Service authentication required"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not hmac.compare_digest(credentials.credentials, configured_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Invalid service credentials"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    # MVP has one configured trusted caller: Router.
    return "router"


def _payload_digest(request: CheckRequest) -> str:
    canonical = json.dumps(
        request.model_dump(mode="json"),
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _load_result(principal: str, request_id: str) -> dict | None:
    with _connection() as connection:
        row = connection.execute(
            "SELECT result_json, expires_at FROM checks WHERE principal = ? AND request_id = ?",
            (principal, request_id),
        ).fetchone()
    if row is None:
        return None
    if _utc_now() >= datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00")):
        return {"expired": True}
    return json.loads(row["result_json"])


@asynccontextmanager
async def lifespan(_: FastAPI):
    _init_database()
    yield


app = FastAPI(
    title="DLP Interoperability API",
    version="1.0.0",
    description="K2 DLP interoperability API",
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def safe_validation_error(_: Request, __: RequestValidationError):
    from fastapi.responses import JSONResponse

    return JSONResponse(
        status_code=400,
        content={
            "error": {
                "code": "INVALID_REQUEST",
                "message": "Request body does not match the API contract",
            }
        },
    )


@app.exception_handler(HTTPException)
async def safe_http_error(_: Request, exc: HTTPException):
    from fastapi.responses import JSONResponse

    detail = exc.detail
    if isinstance(detail, dict) and "code" in detail:
        error = detail
    else:
        error = {"code": "REQUEST_ERROR", "message": "Request could not be processed"}
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": error},
        headers=exc.headers,
    )


@app.get("/health/ready", tags=["system"])
def ready() -> dict:
    if not settings.DLP_SERVICE_TOKEN:
        raise HTTPException(
            status_code=503,
            detail={"code": "DLP_NOT_CONFIGURED", "message": "Service authentication is not configured"},
        )
    try:
        _init_database()
    except Exception:
        raise HTTPException(
            status_code=503,
            detail={"code": "DLP_NOT_READY", "message": "Service storage is unavailable"},
        ) from None
    return {"status": "ready"}


@app.post(
    "/interop/v1/check",
    response_model=Done,
    responses={202: {"model": Pending}},
    tags=["interop"],
)
def check(request: CheckRequest, principal: str = Depends(_authenticate)) -> dict:
    fragment_ids = [fragment.id for fragment in request.fragments]
    if len(fragment_ids) != len(set(fragment_ids)):
        raise HTTPException(
            status_code=400,
            detail={"code": "INVALID_REQUEST", "message": "Fragment identifiers must be unique"},
        )

    digest = _payload_digest(request)
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            """
            SELECT payload_sha256, result_json, expires_at
            FROM checks WHERE principal = ? AND request_id = ?
            """,
            (principal, request.request_id),
        ).fetchone()

        if existing is not None:
            if not hmac.compare_digest(existing["payload_sha256"], digest):
                raise HTTPException(
                    status_code=409,
                    detail={"code": "REQUEST_ID_CONFLICT", "message": "Request identifier is already in use"},
                )
            if _utc_now() >= datetime.fromisoformat(existing["expires_at"].replace("Z", "+00:00")):
                raise HTTPException(
                    status_code=410,
                    detail={"code": "RESULT_EXPIRED", "message": "The result has expired"},
                )
            return json.loads(existing["result_json"])

        expires_at = _format_utc(_utc_now() + timedelta(seconds=settings.DLP_RESULT_TTL_SECONDS))
        decision = decide_fragments([fragment.model_dump() for fragment in request.fragments])
        result = {
            "request_id": request.request_id,
            "status": "done",
            "verdict": decision["verdict"],
            "fragments": decision["fragments"],
            "incident": decision["incident"],
            "expires_at": expires_at,
        }
        connection.execute(
            """
            INSERT INTO checks (principal, request_id, payload_sha256, result_json, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (principal, request.request_id, digest, json.dumps(result, ensure_ascii=False), expires_at),
        )
    return result


@app.get("/interop/v1/check/{request_id}", response_model=Done, tags=["interop"])
def get_check(request_id: str, principal: str = Depends(_authenticate)) -> dict:
    result = _load_result(principal, request_id)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "REQUEST_NOT_FOUND", "message": "Request was not found"},
        )
    if result.get("expired"):
        raise HTTPException(
            status_code=410,
            detail={"code": "RESULT_EXPIRED", "message": "The result has expired"},
        )
    return result
