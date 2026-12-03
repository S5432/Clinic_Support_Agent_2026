from collections.abc import Callable
from typing import Annotated

from fastapi import Depends

from app.core.constants import ROLE_ADMIN
from app.core.exceptions import AuthorizationError
from app.db.models.user import User
from app.dependencies.auth import CurrentUser


def require_role(*allowed_roles: str) -> Callable:
    """Build a dependency that requires at least one database-backed role."""
    required = frozenset(allowed_roles)

    async def role_checker(current_user: CurrentUser) -> User:
        actual = {role.name for role in current_user.roles}
        if not actual.intersection(required):
            raise AuthorizationError()
        return current_user

    return role_checker


def has_role(user: User, role_name: str) -> bool:
    return any(role.name == role_name for role in user.roles)


RequireAdmin = Annotated[User, Depends(require_role(ROLE_ADMIN))]
