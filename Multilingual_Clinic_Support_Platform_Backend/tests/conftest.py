# """Shared pytest configuration.

# Integration tests need the same PostgreSQL + Redis that the app uses
# (start them with ``docker compose up -d postgres redis`` and run
# ``alembic upgrade head`` first).
# """
# import os

# # Must happen BEFORE ``app.main`` is imported by any test module: the global
# # per-IP limiter would otherwise throttle the test-suite itself.  The limiter
# # has its own dedicated unit tests (tests/api/test_security_middleware.py).
# os.environ.setdefault("RATE_LIMIT_ENABLED", "false")

# import pytest
# import pytest_asyncio
# from asgi_lifespan import LifespanManager
# from httpx import ASGITransport, AsyncClient



# @pytest_asyncio.fixture
# async def client():
#     # Imported lazily so pure unit tests do not need DATABASE_URL / Redis.
#     from app.main import app

#     async with LifespanManager(app) as manager:
#         async with AsyncClient(
#             transport=ASGITransport(app=manager.app),
#             base_url="http://testserver",
#         ) as http_client:
#             yield http_client


# @pytest.fixture
# def sent_emails(monkeypatch):
#     """Capture raw verification tokens instead of queueing Celery tasks.

#     Returns ``{email: [raw_token, ...]}`` (newest last).
#     """
#     captured: dict[str, list[str]] = {}

#     def fake_queue(*, email: str, full_name: str | None, raw_token: str) -> bool:
#         captured.setdefault(email, []).append(raw_token)
#         return True

#     monkeypatch.setattr("app.services.user_service.queue_verification_email", fake_queue)
#     monkeypatch.setattr(
#         "app.services.email_verification_service.queue_verification_email", fake_queue
#     )
#     return captured



"""Shared pytest configuration.

Integration tests use the configured PostgreSQL and Redis services.

Start services with:
    docker compose -p phase6test up -d postgres redis

Run migrations before executing integration tests:
    alembic upgrade head
"""

import os

# These environment variables must be configured BEFORE importing app.main
# or any application module that loads cached settings.

# Disable application-level rate limiting during integration tests.
# Rate limiter behavior is tested separately.
os.environ["RATE_LIMIT_ENABLED"] = "false"

# Allow the hostname used by HTTPX and Starlette test clients.
# This override applies only to the pytest process.
os.environ["ALLOWED_HOSTS"] = (
    '["localhost", "127.0.0.1", "testserver"]'
)

import pytest
import pytest_asyncio
from asgi_lifespan import LifespanManager
from httpx import ASGITransport, AsyncClient


@pytest_asyncio.fixture
async def client():
    """Provide an asynchronous HTTP client with application lifespan."""

    from app.main import app

    async with LifespanManager(app) as manager:
        async with AsyncClient(
            transport=ASGITransport(app=manager.app),
            base_url="http://testserver",
        ) as http_client:
            yield http_client


@pytest.fixture
def sent_emails(monkeypatch):
    """Capture raw verification tokens instead of queueing Celery tasks.

    Returns:
        {email: [raw_token, ...]}
    """

    captured: dict[str, list[str]] = {}

    def fake_queue(
        *,
        email: str,
        full_name: str | None,
        raw_token: str,
    ) -> bool:
        captured.setdefault(email, []).append(raw_token)
        return True

    monkeypatch.setattr(
        "app.services.user_service.queue_verification_email",
        fake_queue,
    )

    monkeypatch.setattr(
        "app.services.email_verification_service.queue_verification_email",
        fake_queue,
    )

    return captured
