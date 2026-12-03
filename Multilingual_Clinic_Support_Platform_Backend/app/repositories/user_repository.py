from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import ROLE_ADMIN
from app.db.models.role import Role
from app.db.models.user import User

# Whitelist of sortable columns (never interpolate user input into ORDER BY).
SORTABLE_COLUMNS = {
    "created_at": User.created_at,
    "updated_at": User.updated_at,
    "email": User.email,
    "full_name": User.full_name,
}


def _escape_like(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )


class UserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_by_email(self, email: str) -> User | None:
        statement = select(User).where(func.lower(User.email) == email.casefold())
        result = await self.session.execute(statement)
        return result.scalar_one_or_none()

    async def get_by_id(self, user_id: UUID) -> User | None:
        return await self.session.get(User, user_id)

    async def create(
        self,
        *,
        email: str,
        full_name: str | None,
        hashed_password: str,
        roles: Sequence[Role] | None = None,
        is_verified: bool = False,
    ) -> User:
        user = User(
            email=email,
            full_name=full_name,
            hashed_password=hashed_password,
            is_verified=is_verified,
            roles=list(roles or []),
        )

        self.session.add(user)

        # Send the INSERT to PostgreSQL without committing the surrounding
        # service transaction, then reload server-generated columns.
        await self.session.flush()
        await self.session.refresh(user)

        return user

    # ------------------------------------------------------------------
    # Admin helpers
    # ------------------------------------------------------------------
    async def list_users(
        self,
        *,
        search: str | None,
        is_active: bool | None,
        is_verified: bool | None,
        role: str | None,
        sort_by: str,
        descending: bool,
        offset: int,
        limit: int,
    ) -> tuple[list[User], int]:
        conditions = []

        if search:
            pattern = f"%{_escape_like(search.strip())}%"
            conditions.append(
                or_(
                    User.email.ilike(pattern, escape="\\"),
                    User.full_name.ilike(pattern, escape="\\"),
                )
            )
        if is_active is not None:
            conditions.append(User.is_active.is_(is_active))
        if is_verified is not None:
            conditions.append(User.is_verified.is_(is_verified))
        if role:
            conditions.append(User.roles.any(Role.name == role))

        total = (
            await self.session.execute(
                select(func.count()).select_from(User).where(*conditions)
            )
        ).scalar_one()

        column = SORTABLE_COLUMNS.get(sort_by, User.created_at)
        order = column.desc() if descending else column.asc()

        rows = await self.session.execute(
            select(User)
            .where(*conditions)
            # ``id`` as tie-breaker keeps pagination stable.
            .order_by(order, User.id)
            .offset(offset)
            .limit(limit)
        )
        return list(rows.scalars().all()), int(total)

    async def lock_active_admin_ids(self) -> list[UUID]:
        """Lock and return all active admin ids (serialises last-admin checks)."""
        rows = await self.session.execute(
            select(User.id)
            .where(User.is_active.is_(True), User.roles.any(Role.name == ROLE_ADMIN))
            .with_for_update()
        )
        return list(rows.scalars().all())

    async def delete(self, user: User) -> None:
        await self.session.delete(user)
        await self.session.flush()
