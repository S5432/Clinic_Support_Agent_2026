from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from fastapi.security import HTTPAuthorizationCredentials

from app.core.config import get_settings
from app.dependencies.auth import CurrentUser, DatabaseSession, bearer_scheme
from app.schemas.auth import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    RefreshRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    TokenResponse,
    VerifyEmailRequest,
)
from app.schemas.common import (
    AUTH_ERRORS,
    ERROR_403,
    ERROR_422,
    ERROR_429,
    MessageResponse,
)
from app.services.auth_service import AuthService
from app.services.email_verification_service import EmailVerificationService
from app.services.password_service import PasswordService

router = APIRouter()
settings = get_settings()


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="Log in with email and password",
    description=(
        "Returns an access token (send as `Authorization: Bearer <token>`), a "
        "refresh token, and the user's profile including `roles`.\n\n"
        "Error codes: `INVALID_CREDENTIALS` (401), `EMAIL_NOT_VERIFIED` (403 - "
        "show a 'resend verification' screen), `ACCOUNT_DISABLED` (403), "
        "`TOO_MANY_LOGIN_ATTEMPTS` (429)."
    ),
    responses={**AUTH_ERRORS, 403: ERROR_403, 422: ERROR_422},
)
async def login(payload: LoginRequest, session: DatabaseSession) -> LoginResponse:
    return await AuthService(session).login(
        email=str(payload.email),
        password=payload.password,
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Exchange a refresh token for a new token pair",
    description="Refresh tokens rotate: the old one stops working. Reusing an old one revokes the whole session.",
    responses={**AUTH_ERRORS, 422: ERROR_422},
)
async def refresh(payload: RefreshRequest, session: DatabaseSession) -> TokenResponse:
    return await AuthService(session).refresh(payload.refresh_token)


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="Log out the current session",
    responses=AUTH_ERRORS,
)
async def logout(
    current_user: CurrentUser,
    access_credentials: Annotated[HTTPAuthorizationCredentials, Depends(bearer_scheme)],
    session: DatabaseSession,
) -> LogoutResponse:
    await AuthService(session).logout(access_credentials.credentials, current_user)
    return LogoutResponse(message="Logged out successfully.")


@router.post(
    "/logout-all",
    response_model=LogoutResponse,
    summary="Log out every session of the current user",
    responses=AUTH_ERRORS,
)
async def logout_all(current_user: CurrentUser, session: DatabaseSession) -> LogoutResponse:
    await AuthService(session).logout_all(current_user)
    return LogoutResponse(message="All sessions have been logged out.")


@router.post(
    "/verify-email",
    response_model=MessageResponse,
    summary="Verify an email address (for frontends)",
    description=(
        "Your `/verify-email?token=...` page reads the token from the URL and "
        "POSTs it here. Error code: `INVALID_VERIFICATION_TOKEN` (400)."
    ),
    responses={400: {"description": "INVALID_VERIFICATION_TOKEN"}, 422: ERROR_422, 429: ERROR_429},
)
async def verify_email(payload: VerifyEmailRequest, session: DatabaseSession) -> MessageResponse:
    message = await EmailVerificationService(session).verify(payload.token)
    return MessageResponse(message=message)


# Only exposed when the email link points at the API itself
# (EMAIL_VERIFICATION_LINK_TARGET=api).  Lets a user verify by simply
# clicking the link in the email - no frontend needed.
if settings.email_verification_link_target == "api":

    @router.get(
        "/verify-email",
        response_model=MessageResponse,
        summary="Verify an email address by clicking the emailed link",
        responses={400: {"description": "INVALID_VERIFICATION_TOKEN"}, 429: ERROR_429},
    )
    async def verify_email_via_link(
        session: DatabaseSession,
        token: Annotated[str, Query(min_length=16, max_length=256)],
    ) -> MessageResponse:
        message = await EmailVerificationService(session).verify(token)
        return MessageResponse(message=message)


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Send a new verification email",
    description=(
        "Always returns 202 with the same message, whether or not the email "
        "exists, so it cannot be used to discover registered addresses. "
        "A short cooldown (default 60 s) applies per account."
    ),
    responses={422: ERROR_422, 429: ERROR_429},
)
async def resend_verification(
    payload: ResendVerificationRequest,
    session: DatabaseSession,
) -> MessageResponse:
    await EmailVerificationService(session).resend(str(payload.email))
    return MessageResponse(
        message="If that account exists and is not verified, a new email has been sent."
    )


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Request a password reset email",
    description=(
        "Always returns 202 with the same message, whether or not the email "
        "belongs to an account, so it cannot be used to discover registered "
        "addresses. If the account exists and is active, an email with a "
        "one-time link to your `/reset-password?token=...` page is sent "
        "(valid 30 min by default; a new request invalidates the old link; "
        "60 s cooldown per account)."
    ),
    responses={422: ERROR_422, 429: ERROR_429},
)
async def forgot_password(
    payload: ForgotPasswordRequest,
    session: DatabaseSession,
) -> MessageResponse:
    await PasswordService(session).request_reset(str(payload.email))
    return MessageResponse(
        message="If an account exists for that email, a password reset link has been sent."
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    summary="Set a new password using the emailed token",
    description=(
        "Your `/reset-password` page reads `token` from the URL and POSTs it "
        "here with the new password. On success **every session of the user "
        "is signed out** (the user must log in again). Error code: "
        "`INVALID_PASSWORD_RESET_TOKEN` (400) - expired, used, or unknown "
        "token; offer 'request a new link'."
    ),
    responses={
        400: {"description": "INVALID_PASSWORD_RESET_TOKEN"},
        422: ERROR_422,
        429: ERROR_429,
    },
)
async def reset_password(
    payload: ResetPasswordRequest,
    session: DatabaseSession,
) -> MessageResponse:
    await PasswordService(session).reset_password(payload.token, payload.new_password)
    return MessageResponse(
        message="Password updated successfully. Please log in with your new password."
    )


@router.post(
    "/change-password",
    response_model=TokenResponse,
    summary="Change my password (logged in)",
    description=(
        "Requires the current password. All OTHER sessions are signed out; "
        "the response contains a NEW token pair for this device - replace the "
        "stored tokens with it. Errors: `INVALID_CURRENT_PASSWORD` (400, do "
        "NOT log the user out), `PASSWORD_UNCHANGED` (400), "
        "`TOO_MANY_PASSWORD_ATTEMPTS` (429)."
    ),
    responses={
        **AUTH_ERRORS,
        400: {"description": "INVALID_CURRENT_PASSWORD or PASSWORD_UNCHANGED"},
        422: ERROR_422,
    },
)
async def change_password(
    payload: ChangePasswordRequest,
    current_user: CurrentUser,
    session: DatabaseSession,
) -> TokenResponse:
    return await PasswordService(session).change_password(
        current_user,
        payload.current_password,
        payload.new_password,
    )
