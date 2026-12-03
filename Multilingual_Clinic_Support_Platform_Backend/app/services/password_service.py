"""Forgot / reset / change password.

Security design (the "production approach")
-------------------------------------------
* Reset tokens are 256-bit random values; only their SHA-256 hash is stored,
  they are single-use and expire (default 30 minutes).
* ``request_reset`` never reveals whether an account exists (same response
  for unknown, unverified and active emails) and has a per-account cooldown.
* Resetting or changing a password signs the user out EVERYWHERE: the
  ``token_version`` is bumped (kills every access token at once) and all
  refresh tokens are revoked.
* ``change_password`` re-authenticates with the current password, throttles
  wrong guesses, and returns a fresh session so the user who made the change
  stays logged in on the device they used.
* Receiving a valid reset link proves ownership of the mailbox, so the email
  is also marked verified.
* A "your password was changed" notification email is queued after each
  change so account takeover is noticed.
"""
import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.exceptions import (
    InvalidCurrentPasswordError,
    InvalidPasswordResetTokenError,
    PasswordUnchangedError,
    TooManyPasswordAttemptsError,
)
from app.core.redis_client import redis_client
from app.core.security import (
    create_refresh_token,
    hash_password_async,
    hash_refresh_token,
    verify_password_async,
)
from app.db.models.password_reset_token import PasswordResetToken
from app.db.models.user import User
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.auth import TokenResponse
from app.services.auth_service import AuthService, login_failure_key

logger = logging.getLogger(__name__)


def hash_reset_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


async def issue_reset_token(session: AsyncSession, user_id) -> str:
    """Create a reset token and return the RAW value (caller owns the txn).

    Older unused tokens of the user are invalidated first, so only the most
    recent email works.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)

    await session.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.user_id == user_id,
            PasswordResetToken.consumed_at.is_(None),
        )
        .values(consumed_at=now)
    )

    raw_token = secrets.token_urlsafe(32)
    session.add(
        PasswordResetToken(
            user_id=user_id,
            token_hash=hash_reset_token(raw_token),
            expires_at=now + timedelta(minutes=settings.password_reset_token_minutes),
        )
    )
    await session.flush()
    return raw_token


def queue_password_reset_email(*, email: str, full_name: str | None, raw_token: str) -> bool:
    """Publish the Celery task AFTER the transaction committed.

    Returns False (and logs) when the broker is down; the user can simply
    request another link.  The raw token is never logged.
    """
    from app.workers.tasks.email_tasks import send_password_reset_email_task

    try:
        send_password_reset_email_task.delay(email, full_name or "", raw_token)
    except Exception:  # noqa: BLE001
        logger.exception("Could not queue password reset email.")
        return False
    return True


def queue_password_changed_email(*, email: str, full_name: str | None) -> bool:
    from app.workers.tasks.email_tasks import send_password_changed_email_task

    try:
        send_password_changed_email_task.delay(email, full_name or "")
    except Exception:  # noqa: BLE001
        logger.exception("Could not queue password-changed notification.")
        return False
    return True


def _change_failure_key(user_id) -> str:
    return f"auth:pwchange-fail:{user_id}"


class PasswordService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.users = UserRepository(session)
        self.refresh_tokens = RefreshTokenRepository(session)
        self.settings = get_settings()

    # ------------------------------------------------------------------
    # 1. Forgot password: request a link
    # ------------------------------------------------------------------
    async def request_reset(self, email: str) -> None:
        """Send a reset link.  Silent for unknown / deactivated accounts."""
        normalized = email.strip().casefold()
        raw_token: str | None = None
        recipient: tuple[str, str | None] | None = None

        async with self.session.begin():
            user = await self.users.get_by_email(normalized)
            if user is None or not user.is_active:
                return

            cooldown = self.settings.password_reset_resend_cooldown_seconds
            if cooldown > 0:
                acquired = await redis_client.set(
                    f"auth:pwreset-request:{user.id}", "1", ex=cooldown, nx=True
                )
                if not acquired:
                    return

            raw_token = await issue_reset_token(self.session, user.id)
            recipient = (user.email, user.full_name)

        if raw_token and recipient:
            queue_password_reset_email(
                email=recipient[0], full_name=recipient[1], raw_token=raw_token
            )

    # ------------------------------------------------------------------
    # 2. Reset password: use the emailed token
    # ------------------------------------------------------------------
    async def reset_password(self, raw_token: str, new_password: str) -> None:
        token_hash = hash_reset_token(raw_token.strip())
        now = datetime.now(timezone.utc)

        async with self.session.begin():
            record = (
                await self.session.execute(
                    select(PasswordResetToken)
                    .where(PasswordResetToken.token_hash == token_hash)
                    .with_for_update()
                )
            ).scalar_one_or_none()

            if record is None or record.consumed_at is not None:
                raise InvalidPasswordResetTokenError()

            expiry = record.expires_at
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if expiry <= now:
                raise InvalidPasswordResetTokenError()

            user = (
                await self.session.execute(
                    select(User).where(User.id == record.user_id).with_for_update()
                )
            ).scalar_one_or_none()

            # A deactivated account cannot be revived through a reset link.
            if user is None or not user.is_active:
                raise InvalidPasswordResetTokenError()

            user.hashed_password = await hash_password_async(new_password)
            user.is_verified = True  # the user proved they own the mailbox
            user.token_version += 1  # every access token dies immediately
            await self.refresh_tokens.revoke_all_for_user(user.id)

            # Burn this and every other outstanding reset link.
            await self.session.execute(
                update(PasswordResetToken)
                .where(
                    PasswordResetToken.user_id == user.id,
                    PasswordResetToken.consumed_at.is_(None),
                )
                .values(consumed_at=now)
            )

            email, full_name = user.email, user.full_name

        # A locked-out user who just proved mailbox ownership may log in again.
        await redis_client.delete(login_failure_key(email.casefold()))

        queue_password_changed_email(email=email, full_name=full_name)

    # ------------------------------------------------------------------
    # 3. Change password while logged in
    # ------------------------------------------------------------------
    async def change_password(
        self,
        user: User,
        current_password: str,
        new_password: str,
    ) -> TokenResponse:
        """Change the password and return a NEW session for this device.

        The caller's ``get_current_user`` dependency already began a
        transaction on this session, so commit/rollback is explicit.
        """
        failure_key = _change_failure_key(user.id)
        attempts = await redis_client.get(failure_key)
        if attempts is not None and int(attempts) >= self.settings.login_max_attempts:
            ttl = await redis_client.ttl(failure_key)
            raise TooManyPasswordAttemptsError(
                headers={"Retry-After": str(max(1, ttl if ttl > 0 else 60))}
            )

        if not await verify_password_async(current_password, user.hashed_password):
            await redis_client.set(
                failure_key, 0, ex=self.settings.login_lockout_seconds, nx=True
            )
            await redis_client.incr(failure_key)
            raise InvalidCurrentPasswordError()

        if current_password == new_password:
            raise PasswordUnchangedError()

        new_hash = await hash_password_async(new_password)

        try:
            user.hashed_password = new_hash
            user.token_version += 1  # signs out every other device
            await self.refresh_tokens.revoke_all_for_user(user.id)

            # Fresh session for the device that made the change.
            family_id = uuid4()
            raw_refresh_token = create_refresh_token()
            await self.refresh_tokens.create(
                user_id=user.id,
                token_hash=hash_refresh_token(raw_refresh_token),
                family_id=family_id,
                expires_at=datetime.now(timezone.utc)
                + timedelta(days=self.settings.refresh_token_days),
            )
            access_token, expires_in = AuthService(self.session)._issue_access_token(
                user, family_id
            )
            email, full_name = user.email, user.full_name
            await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise

        await redis_client.delete(failure_key)
        queue_password_changed_email(email=email, full_name=full_name)

        return TokenResponse(
            access_token=access_token,
            refresh_token=raw_refresh_token,
            expires_in=expires_in,
        )
