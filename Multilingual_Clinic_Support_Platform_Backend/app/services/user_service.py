import asyncio
import logging

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import ROLE_USER
from app.core.exceptions import UserAlreadyExistsError
from app.core.security import hash_password
from app.db.models.user import User
from app.repositories.role_repository import RoleRepository
from app.repositories.user_repository import UserRepository
from app.schemas.user import UserCreate, UserProfileUpdate
from app.services.email_verification_service import (
    issue_verification_token,
    queue_verification_email,
)

logger = logging.getLogger(__name__)

# Re-exported for backwards compatibility with older imports.
__all__ = ["UserService", "UserAlreadyExistsError"]


class UserService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.repository = UserRepository(session)
        self.roles = RoleRepository(session)

    async def register_user(self, payload: UserCreate) -> User:
        email = str(payload.email).strip().casefold()

        try:
            async with self.session.begin():
                if await self.repository.get_by_email(email) is not None:
                    raise UserAlreadyExistsError()

                hashed_password = await asyncio.to_thread(hash_password, payload.password)

                # Every public registration gets the plain "user" role, never "admin".
                user_role = await self.roles.get_or_create(ROLE_USER)

                user = await self.repository.create(
                    email=email,
                    full_name=payload.full_name,
                    hashed_password=hashed_password,
                    roles=[user_role],
                    is_verified=False,
                )

                raw_token = await issue_verification_token(self.session, user.id)

        except IntegrityError as exc:
            # The unique index is the final guard against concurrent signups.
            raise UserAlreadyExistsError() from exc

        # The transaction has committed; only now publish the background job.
        queue_verification_email(
            email=user.email,
            full_name=user.full_name,
            raw_token=raw_token,
        )

        return user

    async def update_profile(self, user: User, payload: UserProfileUpdate) -> User:
        user.full_name = payload.full_name

        await self.session.flush()
        await self.session.commit()
        await self.session.refresh(user)

        return user
