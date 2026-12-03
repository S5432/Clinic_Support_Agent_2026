from fastapi import APIRouter, status

from app.dependencies.auth import CurrentUser, DatabaseSession
from app.schemas.common import AUTH_ERRORS, ERROR_409, ERROR_422, ERROR_429
from app.schemas.user import UserCreate, UserProfileUpdate, UserRead
from app.services.user_service import UserService

router = APIRouter()


@router.post(
    "",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new account",
    description=(
        "Creates an unverified account with the `user` role and queues a "
        "verification email. The user must verify before logging in. "
        "Error code: `EMAIL_ALREADY_REGISTERED` (409)."
    ),
    responses={409: ERROR_409, 422: ERROR_422, 429: ERROR_429},
)
async def register_user(payload: UserCreate, session: DatabaseSession) -> UserRead:
    user = await UserService(session).register_user(payload)
    return UserRead.model_validate(user)


@router.get(
    "/me",
    response_model=UserRead,
    summary="Get my profile",
    responses=AUTH_ERRORS,
)
async def get_my_profile(current_user: CurrentUser) -> UserRead:
    return UserRead.model_validate(current_user)


@router.patch(
    "/me",
    response_model=UserRead,
    summary="Update my profile",
    responses={**AUTH_ERRORS, 422: ERROR_422},
)
async def update_my_profile(
    payload: UserProfileUpdate,
    current_user: CurrentUser,
    session: DatabaseSession,
) -> UserRead:
    user = await UserService(session).update_profile(current_user, payload)
    return UserRead.model_validate(user)
