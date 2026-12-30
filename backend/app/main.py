"""FastAPI application factory with security headers, correlation IDs, and health probes."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api.v1 import api_v1_router
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.logging import (
    configure_logging,
    correlation_id_ctx,
    get_logger,
    redact_secrets,
)
from app.core.redis_client import get_redis_client
from app.db.session import get_engine

logger = get_logger(__name__)

_MAX_CORRELATION_ID_LENGTH = 128


def _resolve_correlation_id(raw_value: str | None) -> str:
    if raw_value:
        candidate = raw_value.strip()
        if (
            candidate
            and len(candidate) <= _MAX_CORRELATION_ID_LENGTH
            and all(32 < ord(ch) < 127 for ch in candidate)
        ):
            return candidate
    return str(uuid.uuid4())


def _check_database() -> bool:
    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        logger.warning("Readiness check failed for database", exc_info=True)
        return False


def _check_redis() -> bool:
    settings = get_settings()
    try:
        redis_client = get_redis_client(settings)
        return bool(redis_client.ping())
    except Exception:
        logger.warning("Readiness check failed for Redis", exc_info=True)
        return False


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    settings.validate_startup_secrets()
    configure_logging()
    logger.info(
        "Application starting in environment=%s mock_mode=%s",
        settings.environment,
        settings.mock_mode,
    )
    yield
    logger.info("Application shutting down")


def create_app() -> FastAPI:
    """Build and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(title=settings.app_name, lifespan=_lifespan)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_redirect_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "private, no-store"
        return response

    @app.middleware("http")
    async def correlation_id_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        correlation_id = _resolve_correlation_id(request.headers.get("X-Correlation-ID"))
        token = correlation_id_ctx.set(correlation_id)
        try:
            response = await call_next(request)
            response.headers["X-Correlation-ID"] = correlation_id
            return response
        finally:
            correlation_id_ctx.reset(token)

    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "details": redact_secrets(exc.details),
                },
                "correlation_id": correlation_id_ctx.get(),
            },
        )

    @app.get("/healthz", tags=["health"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["health"])
    async def readyz() -> JSONResponse:
        db_ok = _check_database()
        redis_ok = _check_redis()
        all_ok = db_ok and redis_ok
        payload = {
            "status": "ready" if all_ok else "not_ready",
            "checks": {
                "database": "ok" if db_ok else "error",
                "redis": "ok" if redis_ok else "error",
            },
        }
        return JSONResponse(status_code=200 if all_ok else 503, content=payload)

    app.include_router(api_v1_router, prefix="/api/v1")

    return app


app = create_app()
