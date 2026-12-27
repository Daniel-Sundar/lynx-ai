"""LYNX AI — FastAPI Application Entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.ai.model_manager import get_model_manager
from app.api.v1 import api_router
from app.core.config import get_settings
from app.core.rate_limit import RateLimitMiddleware, SecurityHeadersMiddleware
from app.database.base import Base
from app.database.seed import run_seed
from app.database.session import SessionLocal, engine
import app.models  # noqa: F401


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    # Ensure schema exists in dev/test fallback if migrations haven't run yet
    if settings.is_sqlite:
        Base.metadata.create_all(bind=engine)

    # Seed roles, provider status, default accounts, and optional synthetic demo records
    db = SessionLocal()
    try:
        run_seed(db)
    finally:
        db.close()

    # Load trained AI model artifacts once at startup (never retrains at startup)
    mgr = get_model_manager()
    loaded = mgr.load_all()
    print(f"[LYNX AI] Startup complete | models loaded: {loaded}")
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="LYNX AI API",
        description=(
            "Intelligent Cyber Threat Detection & Autonomous Defense Platform — "
            "Detect. Understand. Predict. Defend."
        ),
        version=settings.app_version,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
    )

    @app.middleware("http")
    async def limit_request_body_size(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.max_upload_bytes + 1024 * 1024:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request body exceeds maximum allowed size ({settings.max_upload_size_mb} MB)."},
                    )
            except ValueError:
                pass
        return await call_next(request)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        detail = str(exc) if not settings.is_production else "An internal server error occurred."
        return JSONResponse(status_code=500, content={"detail": detail, "error_code": "INTERNAL_ERROR"})

    app.include_router(api_router)

    @app.get("/health", tags=["Health"])
    def root_health():
        mgr = get_model_manager()
        h = mgr.get_health()
        return {
            "status": "ok",
            "app": settings.app_name,
            "tagline": settings.app_tagline,
            "version": settings.app_version,
            "models_status": h["overall_status"],
            "models_loaded": h["loaded_count"],
        }

    return app


app = create_app()
