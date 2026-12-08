"""FastAPI application entrypoint, middleware registration, and lifecycle management."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from src.audit.router import router as audit_router
from src.auth.router import router as auth_router
from src.auth.service import ensure_initial_operator
from src.config import Settings, get_settings
from src.database import AsyncSessionLocal, engine
from src.firewalls.router import router as firewalls_router
from src.jobs.router import router as jobs_router
from src.jobs.router import snapshots_router
from src.security.masking import configure_logging, mask_log_message
from src.security.middleware import AuditLoggingMiddleware, sanitize_validation_errors
from src.sophos.modules import register_module_handlers
from src.sophos.modules import router as modules_router

logger = logging.getLogger("sophos_manager.main")


def create_app(
    *,
    settings: Settings | None = None,
    run_startup_seed: bool = True,
) -> FastAPI:
    """Build and configure the Sophos Web Manager FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(cfg.LOG_LEVEL)
    register_module_handlers()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if run_startup_seed and (cfg.ADMIN_PASSWORD or "").strip():
            try:
                async with AsyncSessionLocal() as session:
                    seeded = await ensure_initial_operator(session, settings=cfg)
                    if seeded is not None:
                        logger.info(
                            "Seeded initial admin operator '%s'.",
                            seeded.username,
                        )
            except SQLAlchemyError as exc:
                logger.warning(
                    "Initial admin operator bootstrap skipped: %s",
                    mask_log_message(str(exc)),
                )

        try:
            yield
        finally:
            await engine.dispose()

    app = FastAPI(
        title="Sophos Web Manager API",
        version="0.1.0",
        description=(
            "API local para automação, cofre de credenciais e auditoria de firewalls "
            "Sophos XG/XGS (SFOS 19.x–22.x)."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(AuditLoggingMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        safe_errors = sanitize_validation_errors(exc.errors())
        logger.warning(
            "Validation error on %s %s: %d issue(s)",
            request.method,
            request.url.path,
            len(safe_errors),
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": safe_errors},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        logger.error(
            "Unhandled error on %s %s: %s",
            request.method,
            request.url.path,
            mask_log_message(f"{exc.__class__.__name__}: {exc}"),
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error."},
        )

    @app.get("/api/health", tags=["health"])
    async def health_check() -> dict[str, str]:
        """Return lightweight service liveness status."""
        return {"status": "ok", "service": "sophos-web-manager"}

    app.include_router(auth_router)
    app.include_router(firewalls_router)
    app.include_router(jobs_router)
    app.include_router(snapshots_router)
    app.include_router(audit_router)
    app.include_router(modules_router)

    return app


app = create_app()
