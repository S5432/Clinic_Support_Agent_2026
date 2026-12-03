"""Schemas shared by every endpoint.

Frontend contract
-----------------
* Success: the resource itself (or ``Page[...]`` for lists, ``MessageResponse``
  for actions that return no resource).
* Failure: ``ErrorResponse`` - always ``{"error": {"code", "message",
  "request_id", "details?"}}``.  Branch on ``error.code``.
"""
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class MessageResponse(BaseModel):
    message: str = Field(examples=["Operation completed successfully."])


class ErrorBody(BaseModel):
    code: str = Field(examples=["EMAIL_NOT_VERIFIED"])
    message: str = Field(examples=["Please verify your email address before logging in."])
    request_id: str | None = Field(
        default=None,
        description="Quote this ID when reporting a problem; it is also in the X-Request-ID header.",
    )
    details: Any | None = Field(
        default=None,
        description="Extra information, e.g. per-field validation errors for VALIDATION_ERROR.",
    )


class ErrorResponse(BaseModel):
    error: ErrorBody


class Page(BaseModel, Generic[T]):
    """Standard pagination envelope for every list endpoint."""

    items: list[T]
    total: int = Field(ge=0, description="Total rows matching the filters.")
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0, description="Total number of pages.")


# Reusable ``responses=`` blocks so OpenAPI documents the error contract.
ERROR_401 = {"model": ErrorResponse, "description": "Missing, invalid, expired or revoked access token."}
ERROR_403 = {"model": ErrorResponse, "description": "Authenticated but not allowed (e.g. not an admin)."}
ERROR_404 = {"model": ErrorResponse, "description": "Resource not found."}
ERROR_409 = {"model": ErrorResponse, "description": "Conflict with current state."}
ERROR_422 = {"model": ErrorResponse, "description": "Validation error (see error.details)."}
ERROR_429 = {"model": ErrorResponse, "description": "Rate limit exceeded; honour the Retry-After header."}

AUTH_ERRORS = {401: ERROR_401, 429: ERROR_429}
ADMIN_ERRORS = {401: ERROR_401, 403: ERROR_403, 429: ERROR_429}
