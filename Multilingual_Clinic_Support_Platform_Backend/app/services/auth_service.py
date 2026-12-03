import hashlib
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from uuid import UUID, uuid4

from jwt.exceptions import InvalidTokenError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.exceptions import (
    AccountDisabledError,
    EmailNotVerifiedError,
    InvalidAuthenticationError,
    InvalidRefreshTokenError,
    TokenValidationError,
    TooManyLoginAttemptsError,
)
from app.core.redis_client import redis_client
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_access_token,
    hash_password,
    hash_refresh_token,
    verify_password_async,
)
from app.db.models.user import User
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.auth import LoginResponse
from app.schemas.auth import TokenResponse
from app.schemas.user import UserRead


@lru_cache
def _dummy_password_hash() -> str:
    """Hash verified when the email is unknown, so response time does not
    reveal whether an account exists."""
    return hash_password("timing-attack-protection-dummy")


def login_failure_key(email: str) -> str:
    """Redis key of the per-account failed-login counter."""
    digest = hashlib.sha256(email.encode("utf-8")).hexdigest()[:32]
    return f"auth:login-fail:{digest}"


_login_failure_key = login_failure_key  # backwards-compatible alias


class AuthService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.users = UserRepository(session)
        self.refresh_tokens = RefreshTokenRepository(session)
        self.settings = get_settings()

    def _issue_access_token(self, user: User, family_id: UUID) -> tuple[str, int]:
        token, _, expires_at = create_access_token(
            user_id=user.id,
            token_version=user.token_version,
            family_id=family_id,
        )
        seconds = max(
            1,
            int((expires_at - datetime.now(timezone.utc)).total_seconds()),
        )
        return token, seconds

    # ------------------------------------------------------------------
    # Brute-force protection (per account, in addition to per-IP limits)
    # ------------------------------------------------------------------
    async def _ensure_not_locked(self, email: str) -> None:
        key = _login_failure_key(email)
        raw = await redis_client.get(key)
        if raw is not None and int(raw) >= self.settings.login_max_attempts:
            ttl = await redis_client.ttl(key)
            raise TooManyLoginAttemptsError(
                headers={"Retry-After": str(max(1, ttl if ttl > 0 else 60))}
            )

    async def _record_failure(self, email: str) -> None:
        key = _login_failure_key(email)
        # SET NX EX first so the key can never exist without an expiry.
        await redis_client.set(
            key, 0, ex=self.settings.login_lockout_seconds, nx=True
        )
        await redis_client.incr(key)

    async def login(self, *, email: str, password: str) -> LoginResponse:
        email = email.strip().casefold()
        await self._ensure_not_locked(email)

        outcome = "invalid"
        tokens: tuple[str, str, int] | None = None
        profile: UserRead | None = None

        async with self.session.begin():
            user = await self.users.get_by_email(email)

            # Always run one Argon2 verification (dummy hash if no such user).
            password_ok = await verify_password_async(
                password,
                user.hashed_password if user is not None else _dummy_password_hash(),
            )

            if user is not None and password_ok:
                # Account-state errors are only revealed AFTER the password
                # is proven correct, so they cannot be used to probe emails.
                if not user.is_active:
                    outcome = "disabled"
                elif not user.is_verified:
                    outcome = "unverified"
                else:
                    outcome = "ok"
                    family_id = uuid4()
                    raw_refresh_token = create_refresh_token()
                    expires_at = datetime.now(timezone.utc) + timedelta(
                        days=self.settings.refresh_token_days
                    )

                    await self.refresh_tokens.create(
                        user_id=user.id,
                        token_hash=hash_refresh_token(raw_refresh_token),
                        family_id=family_id,
                        expires_at=expires_at,
                    )

                    access_token, expires_in = self._issue_access_token(user, family_id)
                    tokens = (access_token, raw_refresh_token, expires_in)
                    profile = UserRead.model_validate(user)

        if outcome == "invalid":
            await self._record_failure(email)
            raise InvalidAuthenticationError("Invalid email or password.")
        if outcome == "disabled":
            raise AccountDisabledError()
        if outcome == "unverified":
            raise EmailNotVerifiedError()

        assert tokens is not None and profile is not None
        await redis_client.delete(_login_failure_key(email))

        return LoginResponse(
            access_token=tokens[0],
            refresh_token=tokens[1],
            expires_in=tokens[2],
            user=profile,
        )

    async def refresh(
        self,
        raw_token: str,
    ) -> TokenResponse:
        now = datetime.now(timezone.utc)
        invalid = False
        result: TokenResponse | None = None
        family_to_revoke: UUID | None = None

        # Do not raise inside this transaction when replay is detected:
        # we must commit the family revocation before returning 401.
        async with self.session.begin():
            record = await self.refresh_tokens.get_by_hash_for_update(
                hash_refresh_token(raw_token)
            )

            if record is None:
                invalid = True

            elif (
                record.is_revoked
                or record.revoked_at is not None
                or record.replaced_by_id is not None
            ):
                family_to_revoke = record.family_id
                await self.refresh_tokens.revoke_family(
                    record.family_id
                )
                invalid = True

            elif record.expires_at <= now:
                family_to_revoke = record.family_id
                await self.refresh_tokens.revoke_family(
                    record.family_id
                )
                invalid = True

            else:
                user_result = await self.session.execute(
                    select(User)
                    .where(User.id == record.user_id)
                    .with_for_update()
                )
                user = user_result.scalar_one_or_none()

                if user is None or not user.is_active:
                    family_to_revoke = record.family_id
                    await self.refresh_tokens.revoke_family(
                        record.family_id
                    )
                    invalid = True

                else:
                    new_raw_token = create_refresh_token()
                    new_expires_at = now + timedelta(
                        days=self.settings.refresh_token_days
                    )

                    replacement = await self.refresh_tokens.create(
                        user_id=user.id,
                        token_hash=hash_refresh_token(new_raw_token),
                        family_id=record.family_id,
                        expires_at=new_expires_at,
                    )

                    record.revoked_at = now
                    record.is_revoked = True
                    record.replaced_by_id = replacement.id

                    access_token, expires_in = (
                        self._issue_access_token(
                            user,
                            record.family_id,
                        )
                    )

                    result = TokenResponse(
                        access_token=access_token,
                        refresh_token=new_raw_token,
                        expires_in=expires_in,
                    )

        if family_to_revoke is not None:
            # If Redis is unavailable, protected APIs fail closed.
            # The database revocation has already been committed.
            await redis_client.set(
                f"auth:revoked-family:{family_to_revoke}",
                "1",
                ex=max(
                    1,
                    self.settings.refresh_token_days * 86400,
                ),
            )

        if invalid or result is None:
            raise InvalidRefreshTokenError()

        return result

    async def logout(
        self,
        access_token: str,
        user: User,
    ) -> None:
        try:
            claims = decode_access_token(access_token)
            jti = claims["jti"]
            exp = int(claims["exp"])
            sid = claims.get("sid")
        except (InvalidTokenError, KeyError, TypeError, ValueError):
            raise TokenValidationError()

        now_ts = int(datetime.now(timezone.utc).timestamp())
        remaining = exp - now_ts

        if remaining > 0:
            await redis_client.set(
                f"auth:revoked:{jti}",
                "1",
                ex=remaining,
            )

        if sid:
            family_id = UUID(sid)
            await redis_client.set(
                f"auth:revoked-family:{family_id}",
                "1",
                ex=max(
                    1,
                    self.settings.refresh_token_days * 86400,
                ),
            )

            await self.refresh_tokens.revoke_family(family_id)

        await self.session.commit()

    async def logout_all(self, user: User) -> None:
        # The authenticated-user dependency has already queried this
        # session. Reuse its transaction rather than nesting begin().
        user.token_version += 1
        await self.refresh_tokens.revoke_all_for_user(user.id)
        await self.session.commit()
