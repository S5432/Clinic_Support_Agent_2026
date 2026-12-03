
import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as SQLAlchemyPoolTimeout
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.exceptions import AppException


logger = logging.getLogger(__name__)


def get_request_id(request: Request) -> str | None:
    """
    Return the request ID when request ID middleware
    has been installed.

    During the current implementation, it may be None.
    """

    return getattr(request.state, "request_id", None)



def create_error_response(
    *,
    status_code: int,
    error_code: str,
    message: str,
    request_id: str | None,
    details: Any = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    error: dict[str, Any] = {
        "code": error_code,
        "message": message,
        "request_id": request_id,
    }

    if details is not None:
        error["details"] = details

    response_headers = dict(headers or {})

    if request_id is not None:
        response_headers["X-Request-ID"] = request_id

    return JSONResponse(
        status_code=status_code,
        content={"error": error},
        headers=response_headers,
    )




async def app_exception_handler(
    request: Request,
    exc: AppException,
) -> JSONResponse:
    """
    Handle known application exceptions.
    """

    request_id = get_request_id(request)

    logger.warning(
        "Application exception: code=%s status=%s request_id=%s",
        exc.error_code,
        exc.status_code,
        request_id,
        extra={"request_id": request_id},
    )

    return create_error_response(
        status_code=exc.status_code,
        error_code=exc.error_code,
        message=exc.message,
        request_id=request_id,
        details=exc.details,
        headers=exc.headers,
    )


async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """
    Handle request validation errors.

    Do not expose submitted input values because they
    may contain passwords, tokens, or personal data.
    """

    safe_errors = []

    for error in exc.errors():
        safe_errors.append(
            {
                "location": [
                    str(item) for item in error.get("loc", ())
                ],
                "message": error.get("msg", "Invalid value."),
                "type": error.get("type", "validation_error"),
            }
        )

    logger.info(
        "Request validation failed: request_id=%s",
        get_request_id(request),
        extra={"request_id": get_request_id(request)},
    )

    return create_error_response(
        status_code=422,
        error_code="VALIDATION_ERROR",
        message="The request contains invalid data.",
        request_id=get_request_id(request),
        details=safe_errors,
    )


async def http_exception_handler(
    request: Request,
    exc: StarletteHTTPException,
) -> JSONResponse:
    """
    Handle FastAPI and Starlette HTTP exceptions.
    """

    messages = {
        400: "The request could not be processed.",
        401: "Authentication is required or invalid.",
        403: "You do not have permission to perform this action.",
        404: "The requested resource was not found.",
        405: "The requested HTTP method is not allowed.",
        409: "The request conflicts with existing data.",
        429: "Too many requests. Please try again later.",
        500: "An unexpected server error occurred.",
        502: "An upstream service returned an error.",
        503: "The service is temporarily unavailable.",
    }

    # Use safe, application-controlled messages instead of
    # exposing arbitrary exception details.
    message = messages.get(
        exc.status_code,
        "The request could not be completed.",
    )

    return create_error_response(
        status_code=exc.status_code,
        error_code=f"HTTP_{exc.status_code}",
        message=message,
        request_id=get_request_id(request),
        headers=exc.headers,
    )


async def redis_exception_handler(
    request: Request,
    exc: RedisError,
) -> JSONResponse:
    """Redis is down: fail closed with a clean 503 (never a stack trace)."""

    request_id = get_request_id(request)
    logger.error(
        "Redis unavailable: request_id=%s error=%s",
        request_id,
        type(exc).__name__,
        extra={"request_id": request_id},
    )
    return create_error_response(
        status_code=503,
        error_code="SERVICE_UNAVAILABLE",
        message="A required service is temporarily unavailable.",
        request_id=request_id,
        headers={"Retry-After": "5"},
    )


async def database_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """Database connection / pool problems -> 503."""

    request_id = get_request_id(request)
    logger.error(
        "Database unavailable: request_id=%s error=%s",
        request_id,
        type(exc).__name__,
        extra={"request_id": request_id},
    )
    return create_error_response(
        status_code=503,
        error_code="DATABASE_UNAVAILABLE",
        message="The database service is temporarily unavailable.",
        request_id=request_id,
        headers={"Retry-After": "5"},
    )


async def unexpected_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """
    Catch unexpected exceptions without exposing
    internal implementation details to clients.
    """

    request_id = get_request_id(request)

    logger.exception(
        "Unhandled application exception: request_id=%s",
        request_id,
        exc_info=(type(exc), exc, exc.__traceback__),
        extra={"request_id": request_id},
    )

    return create_error_response(
        status_code=500,
        error_code="INTERNAL_SERVER_ERROR",
        message="An unexpected server error occurred.",
        request_id=request_id,
    )


def register_exception_handlers(application: FastAPI) -> None:
    """
    Register global exception handlers.
    """

    application.add_exception_handler(
        AppException,
        app_exception_handler,
    )

    application.add_exception_handler(
        RequestValidationError,
        validation_exception_handler,
    )

    application.add_exception_handler(
        StarletteHTTPException,
        http_exception_handler,
    )

    application.add_exception_handler(RedisError, redis_exception_handler)

    for database_error in (OperationalError, InterfaceError, SQLAlchemyPoolTimeout):
        application.add_exception_handler(database_error, database_exception_handler)

    application.add_exception_handler(
        Exception,
        unexpected_exception_handler,
    )
