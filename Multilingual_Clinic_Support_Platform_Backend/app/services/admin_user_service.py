"""Administrator operations on user accounts."""
import math
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import ROLE_ADMIN
from app.core.exceptions import (
    LastAdminError,
    SelfActionNotAllowedError,
    UserNotFoundError,
)
from app.db.models.user import User
from app.dependencies.permissions import has_role
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.common import Page
from app.schemas.user import UserRead


class AdminUserService:
    """All methods commit their own transaction.

    The admin's own ``get_current_user`` lookup has already begun a
    transaction on this session, so we use explicit commit/rollback rather
    than ``session.begin()``.
    """

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.users = UserRepository(session)
        self.refresh_tokens = RefreshTokenRepository(session)

    async def list_users(
        self,
        *,
        search: str | None,
        is_active: bool | None,
        is_verified: bool | None,
        role: str | None,
        sort_by: str,
        descending: bool,
        page: int,
        page_size: int,
    ) -> Page[UserRead]:
        rows, total = await self.users.list_users(
            search=search,
            is_active=is_active,
            is_verified=is_verified,
            role=role,
            sort_by=sort_by,
            descending=descending,
            offset=(page - 1) * page_size,
            limit=page_size,
        )
        return Page[UserRead](
            items=[UserRead.model_validate(u) for u in rows],
            total=total,
            page=page,
            page_size=page_size,
            pages=math.ceil(total / page_size) if total else 0,
        )

    async def get_user(self, user_id: UUID) -> User:
        user = await self.users.get_by_id(user_id)
        if user is None:
            raise UserNotFoundError()
        return user

    async def _guard_destructive_action(self, actor: User, target: User) -> None:
        """Block self-lockout and removal of the last active administrator."""
        if actor.id == target.id:
            raise SelfActionNotAllowedError()

        if target.is_active and has_role(target, ROLE_ADMIN):
            # Lock the admin rows so two admins cannot remove each other
            # concurrently and leave the system without an administrator.
            active_admin_ids = await self.users.lock_active_admin_ids()
            if len(active_admin_ids) <= 1:
                raise LastAdminError()

    async def _end_all_sessions(self, user: User) -> None:
        user.token_version += 1
        await self.refresh_tokens.revoke_all_for_user(user.id)

    async def deactivate(self, actor: User, user_id: UUID) -> User:
        target = await self.get_user(user_id)
        try:
            if target.is_active:
                await self._guard_destructive_action(actor, target)
                target.is_active = False
                # Immediately invalidate every access + refresh token.
                await self._end_all_sessions(target)
            await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise
        await self.session.refresh(target)
        return target

    async def activate(self, user_id: UUID) -> User:
        target = await self.get_user(user_id)
        try:
            if not target.is_active:
                target.is_active = True
            await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise
        await self.session.refresh(target)
        return target

    async def delete_permanently(self, actor: User, user_id: UUID) -> None:
        """Hard-delete the user row.

        Related rows (refresh tokens, verification tokens, role links) are
        removed by ``ON DELETE CASCADE`` foreign keys.  Existing access
        tokens stop working at once because the user no longer exists.
        """
        target = await self.get_user(user_id)
        try:
            await self._guard_destructive_action(actor, target)
            await self.users.delete(target)
            await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise
