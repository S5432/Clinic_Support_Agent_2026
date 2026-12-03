"""FastAPI application factory (Phase 6 - production hardening)."""
import re

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.routing import APIRoute
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.router import api_router
from app.core.config import get_settings
from app.core.exception_handlers import register_exception_handlers
from app.core.lifespan import lifespan
from app.core.logging_config import configure_logging
from app.core.redis_client import redis_client
from app.middleware.body_limit import BodySizeLimitMiddleware
from app.middleware.logging import HTTPLoggingMiddleware
from app.middleware.rate_limit import RateLimitMiddleware, RedisRateLimitBackend
from app.middleware.request_id import RequestIDMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware

settings = get_settings()

# Configure logging before the application is created.
configure_logging()

API_DESCRIPTION = """
Production-ready FastAPI template.

**Authentication:** `POST /auth/login`, then send `Authorization: Bearer <access_token>`.

**Errors:** every error has the same shape:
`{"error": {"code": "...", "message": "...", "request_id": "...", "details": ...}}`.
Branch on `error.code`; quote `request_id` when reporting problems.

**Lists:** list endpoints return `{items, total, page, page_size, pages}`.
"""


def _operation_id(route: APIRoute) -> str:
    """Stable, readable operation ids (e.g. ``authentication_login``).

    Makes generated frontend clients (openapi-typescript, orval, ...) clean.
    """
    tag = route.tags[0] if route.tags else "default"
    slug = re.sub(r"[^a-z0-9]+", "_", str(tag).lower()).strip("_")
    return f"{slug}_{route.name}"


def create_app() -> FastAPI:
    docs_enabled = settings.docs_enabled

    application = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description=API_DESCRIPTION,
        debug=settings.debug,
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        generate_unique_id_function=_operation_id,
    )

    register_exception_handlers(application)

    # --------------------------------------------------------------
    # Middleware.  Starlette treats the LAST one added as the OUTERMOST.
    # Resulting request path (outer -> inner):
    #   RequestID -> Logging -> SecurityHeaders -> TrustedHost -> CORS
    #   -> BodySizeLimit -> RateLimit -> routes
    # CORS sits outside the rate limiter so 429 responses still carry CORS
    # headers and the browser can read them.
    # --------------------------------------------------------------
    if settings.rate_limit_enabled:
        application.add_middleware(
            RateLimitMiddleware,
            backend=RedisRateLimitBackend(redis_client),
            requests=settings.rate_limit_requests,
            auth_requests=settings.rate_limit_auth_requests,
            window_seconds=settings.rate_limit_window_seconds,
            api_prefix=settings.api_v1_prefix,
            trust_proxy_headers=settings.trust_proxy_headers,
        )

    application.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_request_body_bytes,
    )

    if settings.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            # Bearer tokens travel in a header, not cookies.
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "Accept"],
            expose_headers=[
                "X-Request-ID",
                "Retry-After",
                "X-RateLimit-Limit",
                "X-RateLimit-Remaining",
                "X-RateLimit-Reset",
            ],
            max_age=600,
        )

    if settings.allowed_hosts:
        application.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=settings.allowed_hosts,
        )

    application.add_middleware(
        SecurityHeadersMiddleware,
        enable_hsts=settings.is_production_like,
    )
    application.add_middleware(HTTPLoggingMiddleware)
    application.add_middleware(RequestIDMiddleware)

    application.include_router(api_router, prefix=settings.api_v1_prefix)

    @application.get("/", tags=["Health"], include_in_schema=False)
    async def root() -> dict[str, str]:
        return {"message": settings.app_name, "status": "running"}

    return application


app = create_app()
