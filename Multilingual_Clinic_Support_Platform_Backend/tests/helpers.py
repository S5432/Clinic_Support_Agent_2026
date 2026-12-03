from uuid import UUID, uuid4

from httpx import AsyncClient
from sqlalchemy import select, update

from app.db.models.role import Role
from app.db.models.user import User
from app.db.session import AsyncSessionFactory

PASSWORD = "Phase6-Test-Strong-Passphrase-2026"


def unique_email(prefix: str = "user") -> str:
    return f"{prefix}-{uuid4().hex[:12]}@example.com"


async def register(client: AsyncClient, email: str, password: str = PASSWORD) -> dict:
    response = await client.post(
        "/api/v1/users",
        json={"email": email, "password": password, "full_name": "Test User"},
    )
    assert response.status_code == 201, response.text
    return response.json()


async def mark_verified(user_id: str) -> None:
    async with AsyncSessionFactory() as session:
        async with session.begin():
            await session.execute(
                update(User).where(User.id == UUID(user_id)).values(is_verified=True)
            )


async def set_active(user_id: str, active: bool) -> None:
    async with AsyncSessionFactory() as session:
        async with session.begin():
            await session.execute(
                update(User).where(User.id == UUID(user_id)).values(is_active=active)
            )


async def grant_role(user_id: str, role_name: str) -> None:
    async with AsyncSessionFactory() as session:
        async with session.begin():
            user = (
                await session.execute(select(User).where(User.id == UUID(user_id)))
            ).scalar_one()
            role = (
                await session.execute(select(Role).where(Role.name == role_name))
            ).scalar_one()
            if all(existing.name != role_name for existing in user.roles):
                user.roles.append(role)


async def login(client: AsyncClient, email: str, password: str = PASSWORD):
    return await client.post(
        "/api/v1/auth/login", json={"email": email, "password": password}
    )


async def verified_user(client: AsyncClient, prefix: str = "user", *, admin: bool = False) -> dict:
    """Register + verify (+ optionally make admin) and log in.

    Returns ``{"id", "email", "token", "headers"}``.
    """
    email = unique_email(prefix)
    created = await register(client, email)
    await mark_verified(created["id"])
    if admin:
        await grant_role(created["id"], "admin")

    response = await login(client, email)
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    return {
        "id": created["id"],
        "email": email,
        "token": token,
        "headers": {"Authorization": f"Bearer {token}"},
    }
