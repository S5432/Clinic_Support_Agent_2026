"""Provision (or repair) an administrator from a trusted command line.

Examples
--------
  # New admin - password is prompted securely:
  python -m scripts.create_admin --email admin@example.com

  # Non-interactive (CI / Docker) - password from the environment:
  ADMIN_PASSWORD='a-long-random-passphrase' python -m scripts.create_admin --email admin@example.com

  # Existing account whose password you forgot / mistyped:
  python -m scripts.create_admin --email admin@example.com --reset-password

  # Inside Docker Compose:
  docker compose run --rm api python -m scripts.create_admin --email admin@example.com

What it guarantees for the account: roles ``user`` + ``admin``, email marked
verified, account active.  An EXISTING account's password is only changed
when ``--reset-password`` is passed.
"""
import argparse
import asyncio
import getpass
import os
import sys

from sqlalchemy import func, select

from app.core.constants import ROLE_ADMIN, ROLE_USER
from app.core.security import hash_password
from app.db.models.user import User
from app.db.session import AsyncSessionFactory, engine
from app.repositories.refresh_token_repository import RefreshTokenRepository
from app.repositories.role_repository import RoleRepository

MIN_ADMIN_PASSWORD_LENGTH = 12


def _read_password(cli_value: str | None) -> str:
    password = cli_value or os.environ.get("ADMIN_PASSWORD")
    if not password:
        password = getpass.getpass("Admin password: ")
        if password != getpass.getpass("Repeat password: "):
            raise ValueError("Passwords do not match.")
    if len(password) < MIN_ADMIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Admin password must contain at least {MIN_ADMIN_PASSWORD_LENGTH} characters."
        )
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters.")
    return password


async def provision_admin(
    email: str,
    password: str | None,
    reset_password: bool,
    full_name: str | None,
) -> None:
    normalized_email = email.strip().casefold()

    try:
        async with AsyncSessionFactory() as session:
            async with session.begin():
                role_repo = RoleRepository(session)
                user_role = await role_repo.get_or_create(ROLE_USER)
                admin_role = await role_repo.get_or_create(ROLE_ADMIN)

                user = (
                    await session.execute(
                        select(User).where(func.lower(User.email) == normalized_email)
                    )
                ).scalar_one_or_none()

                if user is None:
                    user = User(
                        email=normalized_email,
                        full_name=full_name,
                        hashed_password=hash_password(_read_password(password)),
                        is_active=True,
                        is_verified=True,
                        roles=[user_role, admin_role],
                    )
                    session.add(user)
                    await session.flush()
                    print(f"Created administrator {normalized_email} (verified, active).")
                    return

                role_names = {role.name for role in user.roles}
                if ROLE_USER not in role_names:
                    user.roles.append(user_role)
                if ROLE_ADMIN not in role_names:
                    user.roles.append(admin_role)

                user.is_verified = True
                user.is_active = True

                if reset_password:
                    user.hashed_password = hash_password(_read_password(password))
                    # End every existing session of this account.
                    user.token_version += 1
                    await RefreshTokenRepository(session).revoke_all_for_user(user.id)
                    print(f"Updated {normalized_email}: admin, verified, active, PASSWORD RESET.")
                else:
                    print(
                        f"Updated existing account {normalized_email}: admin, verified, active.\n"
                        "Its password was NOT changed (it keeps the password chosen at signup).\n"
                        "Forgot it? Re-run with --reset-password."
                    )
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision a FastAPI administrator.")
    parser.add_argument("--email", required=True, help="Administrator email address")
    parser.add_argument("--password", help="Password (prefer the prompt or ADMIN_PASSWORD env var)")
    parser.add_argument("--full-name", help="Display name for a newly created account")
    parser.add_argument(
        "--reset-password",
        action="store_true",
        help="Also set a new password when the account already exists",
    )
    args = parser.parse_args()

    try:
        asyncio.run(
            provision_admin(args.email, args.password, args.reset_password, args.full_name)
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
