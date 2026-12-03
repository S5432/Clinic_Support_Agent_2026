"""Admin-only user management.

Every route on this router requires the ``admin`` role (enforced once, at
router level, so endpoints added later are protected by default).
"""
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status

from app.core.constants import ROLE_ADMIN
from app.dependencies.auth import DatabaseSession
from app.dependencies.permissions import RequireAdmin, require_role
from app.schemas.common import ADMIN_ERRORS, ERROR_404, ERROR_409, ERROR_422, Page
from app.schemas.user import UserRead
from app.services.admin_user_service import AdminUserService

router = APIRouter(dependencies=[Depends(require_role(ROLE_ADMIN))])

SortField = Literal["created_at", "updated_at", "email", "full_name"]


@router.get(
    "",
    response_model=Page[UserRead],
    summary="List users (search, filter, sort, paginate)",
    responses={**ADMIN_ERRORS, 422: ERROR_422},
)
async def list_users(
    session: DatabaseSession,
    search: Annotated[str | None, Query(max_length=100, description="Matches email or full name.")] = None,
    is_active: Annotated[bool | None, Query()] = None,
    is_verified: Annotated[bool | None, Query()] = None,
    role: Annotated[str | None, Query(max_length=50, description='e.g. "admin" or "user".')] = None,
    sort_by: SortField = "created_at",
    order: Literal["asc", "desc"] = "desc",
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> Page[UserRead]:
    return await AdminUserService(session).list_users(
        search=search,
        is_active=is_active,
        is_verified=is_verified,
        role=role,
        sort_by=sort_by,
        descending=(order == "desc"),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{user_id}",
    response_model=UserRead,
    summary="Get one user",
    responses={**ADMIN_ERRORS, 404: ERROR_404},
)
async def get_user(user_id: UUID, session: DatabaseSession) -> UserRead:
    return UserRead.model_validate(await AdminUserService(session).get_user(user_id))


@router.patch(
    "/{user_id}/deactivate",
    response_model=UserRead,
    summary="Deactivate a user (reversible)",
    description=(
        "Blocks login and immediately revokes all of the user's sessions. "
        "Data is kept. Errors: `SELF_ACTION_NOT_ALLOWED`, `LAST_ADMIN_PROTECTED` (409)."
    ),
    responses={**ADMIN_ERRORS, 404: ERROR_404, 409: ERROR_409},
)
async def deactivate_user(
    user_id: UUID,
    admin: RequireAdmin,
    session: DatabaseSession,
) -> UserRead:
    user = await AdminUserService(session).deactivate(admin, user_id)
    return UserRead.model_validate(user)


@router.patch(
    "/{user_id}/activate",
    response_model=UserRead,
    summary="Re-activate a deactivated user",
    responses={**ADMIN_ERRORS, 404: ERROR_404},
)
async def activate_user(user_id: UUID, session: DatabaseSession) -> UserRead:
    user = await AdminUserService(session).activate(user_id)
    return UserRead.model_validate(user)


@router.delete(
    "/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Permanently delete a user (irreversible)",
    description=(
        "Removes the user and all related rows from the database. This cannot "
        "be undone - prefer *deactivate* unless data must be erased. "
        "Errors: `SELF_ACTION_NOT_ALLOWED`, `LAST_ADMIN_PROTECTED` (409)."
    ),
    responses={**ADMIN_ERRORS, 404: ERROR_404, 409: ERROR_409},
)
async def delete_user(
    user_id: UUID,
    admin: RequireAdmin,
    session: DatabaseSession,
) -> Response:
    await AdminUserService(session).delete_permanently(admin, user_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
