
from typing import Any


class AppException(Exception):
    """
    Base class for expected application exceptions.

    All application exceptions should inherit from this class.
    """

    status_code: int = 500
    error_code: str = "APPLICATION_ERROR"
    default_message: str = "An application error occurred."

    def __init__(
        self,
        message: str | None = None,
        *,
        details: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.message = message or self.default_message
        self.details = details
        self.headers = headers

        super().__init__(self.message)


# --------------------------------------------------
# 1. Authentication
# --------------------------------------------------

class AuthenticationError(AppException):
    status_code = 401
    error_code = "AUTHENTICATION_FAILED"
    default_message = "Authentication failed."


class InvalidAuthenticationError(AuthenticationError):
    error_code = "INVALID_CREDENTIALS"
    default_message = "Invalid authentication credentials."

    def __init__(self, message: str | None = None, **kwargs: Any) -> None:
        kwargs.setdefault(
            "headers",
            {"WWW-Authenticate": "Bearer"},
        )
        super().__init__(message, **kwargs)


# --------------------------------------------------
# 2. Authorization
# --------------------------------------------------

class AuthorizationError(AppException):
    status_code = 403
    error_code = "ACCESS_FORBIDDEN"
    default_message = "You do not have permission to perform this action."


# --------------------------------------------------
# 3. Resource not found
# --------------------------------------------------

class ResourceNotFoundError(AppException):
    status_code = 404
    error_code = "RESOURCE_NOT_FOUND"
    default_message = "The requested resource was not found."


# --------------------------------------------------
# 4. Resource conflicts
# --------------------------------------------------

class ConflictError(AppException):
    status_code = 409
    error_code = "RESOURCE_CONFLICT"
    default_message = "The requested operation conflicts with existing data."


class DuplicateResourceError(ConflictError):
    error_code = "DUPLICATE_RESOURCE"
    default_message = "A resource with this information already exists."


# --------------------------------------------------
# 5. Rate limiting
# --------------------------------------------------

class RateLimitExceededError(AppException):
    status_code = 429
    error_code = "RATE_LIMIT_EXCEEDED"
    default_message = "Too many requests. Please try again later."


# --------------------------------------------------
# 6. External service failures
# --------------------------------------------------

class ExternalServiceError(AppException):
    status_code = 502
    error_code = "EXTERNAL_SERVICE_ERROR"
    default_message = "An external service request failed."


class ExternalServiceUnavailableError(AppException):
    status_code = 503
    error_code = "EXTERNAL_SERVICE_UNAVAILABLE"
    default_message = "An external service is temporarily unavailable."


# --------------------------------------------------
# 7. Database failures
# --------------------------------------------------

class DatabaseError(AppException):
    status_code = 503
    error_code = "DATABASE_UNAVAILABLE"
    default_message = "The database service is temporarily unavailable."


# --------------------------------------------------
# 8. Request errors
# --------------------------------------------------

class InvalidRequestError(AppException):
    status_code = 400
    error_code = "INVALID_REQUEST"
    default_message = "The request could not be processed."


# --------------------------------------------------
# 9. Internal application errors
# --------------------------------------------------

class InternalServerError(AppException):
    status_code = 500
    error_code = "INTERNAL_SERVER_ERROR"
    default_message = "An unexpected server error occurred."


# ==================================================================
# Domain-specific exceptions
#
# The ``error_code`` is part of the public API contract: frontend code
# should branch on ``error.code`` (never on the human readable message).
# ==================================================================

# --- Authentication -------------------------------------------------

class TokenValidationError(AuthenticationError):
    """Access token missing, malformed, expired, or revoked."""

    error_code = "INVALID_TOKEN"
    default_message = "Could not validate credentials."

    def __init__(self, message: str | None = None, **kwargs: Any) -> None:
        kwargs.setdefault("headers", {"WWW-Authenticate": "Bearer"})
        super().__init__(message, **kwargs)


class InvalidRefreshTokenError(AuthenticationError):
    error_code = "INVALID_REFRESH_TOKEN"
    default_message = "Invalid refresh token."


class EmailNotVerifiedError(AuthorizationError):
    error_code = "EMAIL_NOT_VERIFIED"
    default_message = "Please verify your email address before logging in."


class AccountDisabledError(AuthorizationError):
    error_code = "ACCOUNT_DISABLED"
    default_message = "This account has been deactivated. Contact support."


class TooManyLoginAttemptsError(RateLimitExceededError):
    error_code = "TOO_MANY_LOGIN_ATTEMPTS"
    default_message = (
        "Too many failed login attempts. Please try again later."
    )


# --- Email verification ---------------------------------------------

class InvalidVerificationTokenError(InvalidRequestError):
    error_code = "INVALID_VERIFICATION_TOKEN"
    default_message = "Invalid or expired verification link."


# --- Users ----------------------------------------------------------

class UserNotFoundError(ResourceNotFoundError):
    error_code = "USER_NOT_FOUND"
    default_message = "User not found."


class UserAlreadyExistsError(DuplicateResourceError):
    error_code = "EMAIL_ALREADY_REGISTERED"
    default_message = "An account with this email already exists."


class SelfActionNotAllowedError(ConflictError):
    error_code = "SELF_ACTION_NOT_ALLOWED"
    default_message = "Administrators cannot perform this action on themselves."


class LastAdminError(ConflictError):
    error_code = "LAST_ADMIN_PROTECTED"
    default_message = "The last active administrator cannot be removed or deactivated."


# --- Password management ---------------------------------------------

class InvalidPasswordResetTokenError(InvalidRequestError):
    error_code = "INVALID_PASSWORD_RESET_TOKEN"
    default_message = "Invalid or expired password reset link."


class InvalidCurrentPasswordError(InvalidRequestError):
    """Wrong current password.  Deliberately 400 (not 401) so a frontend does
    not mistake it for an expired session and log the user out."""

    error_code = "INVALID_CURRENT_PASSWORD"
    default_message = "The current password is incorrect."


class PasswordUnchangedError(InvalidRequestError):
    error_code = "PASSWORD_UNCHANGED"
    default_message = "The new password must be different from the current password."


class TooManyPasswordAttemptsError(RateLimitExceededError):
    error_code = "TOO_MANY_PASSWORD_ATTEMPTS"
    default_message = "Too many incorrect attempts. Please try again later."
