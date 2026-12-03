"""Email-verification tokens: issue, verify and resend."""
import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.exceptions import InvalidVerificationTokenError
from app.core.redis_client import redis_client
from app.db.models.email_verification_token import EmailVerificationToken
from app.db.models.user import User
from app.repositories.user_repository import UserRepository

logger = logging.getLogger(__name__)


def hash_verification_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


async def issue_verification_token(session: AsyncSession, user_id: UUID) -> str:
    """Create a verification token row and return the RAW token.

    Only the SHA-256 hash is stored.  The caller owns the transaction.
    Any older unused tokens for the user are invalidated first.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)

    await session.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.user_id == user_id,
            EmailVerificationToken.consumed_at.is_(None),
        )
        .values(consumed_at=now)
    )

    raw_token = secrets.token_urlsafe(32)
    session.add(
        EmailVerificationToken(
            user_id=user_id,
            token_hash=hash_verification_token(raw_token),
            expires_at=now + timedelta(minutes=settings.email_verification_token_minutes),
        )
    )
    await session.flush()
    return raw_token


def queue_verification_email(*, email: str, full_name: str | None, raw_token: str) -> bool:
    """Publish the Celery task.  Call ONLY after the DB transaction committed.

    Returns False (and logs) if the broker is unavailable; the user can then
    use POST /auth/resend-verification.  The raw token is never logged.
    """
    from app.workers.tasks.email_tasks import send_verification_email_task

    try:
        send_verification_email_task.delay(email, full_name or "", raw_token)
    except Exception:  # noqa: BLE001
        logger.exception("Could not queue verification email.")
        return False
    return True


class EmailVerificationService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.users = UserRepository(session)
        self.settings = get_settings()

    async def verify(self, raw_token: str) -> str:
        """Consume a token and mark the user verified.  Returns a message."""
        token_hash = hash_verification_token(raw_token.strip())
        now = datetime.now(timezone.utc)

        async with self.session.begin():
            result = await self.session.execute(
                select(EmailVerificationToken)
                .where(EmailVerificationToken.token_hash == token_hash)
                .with_for_update()
            )
            record = result.scalar_one_or_none()
            if record is None:
                raise InvalidVerificationTokenError()

            user = (
                await self.session.execute(
                    select(User).where(User.id == record.user_id).with_for_update()
                )
            ).scalar_one_or_none()
            if user is None:
                raise InvalidVerificationTokenError()

            # Clicking the link twice (or an email scanner pre-fetching it)
            # must not turn a success into an error.
            if user.is_verified:
                return "Email address is already verified."

            if record.consumed_at is not None:
                raise InvalidVerificationTokenError()

            expiry = record.expires_at
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if expiry <= now:
                raise InvalidVerificationTokenError()

            user.is_verified = True
            record.consumed_at = now

        return "Email verified successfully. You can now log in."

    async def resend(self, email: str) -> None:
        """Send a fresh link.  Never reveals whether the account exists."""
        normalized = email.strip().casefold()
        raw_token: str | None = None
        recipient: tuple[str, str | None] | None = None

        async with self.session.begin():
            user = await self.users.get_by_email(normalized)
            if user is None or user.is_verified or not user.is_active:
                return

            cooldown = self.settings.email_verification_resend_cooldown_seconds
            if cooldown > 0:
                acquired = await redis_client.set(
                    f"auth:verify-resend:{user.id}", "1", ex=cooldown, nx=True
                )
                if not acquired:
                    return

            raw_token = await issue_verification_token(self.session, user.id)
            recipient = (user.email, user.full_name)

        if raw_token and recipient:
            queue_verification_email(
                email=recipient[0], full_name=recipient[1], raw_token=raw_token
            )
