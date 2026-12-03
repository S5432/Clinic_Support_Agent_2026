import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.core.redis_client import redis_client
from app.db.session import engine

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Fail fast if Redis is unavailable: authentication must not start in a
    # partially functional state.
    await redis_client.ping()
    logger.info("Application startup complete.")

    try:
        yield
    finally:
        await redis_client.aclose()
        await engine.dispose()
        logger.info("Application shutdown complete.")
