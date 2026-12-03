import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.core.redis_client import redis_client
from app.dependencies.auth import DatabaseSession

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Health"])


@router.get("/live", summary="Liveness probe (process is running)")
async def liveness_check() -> dict[str, str]:
    return {"status": "alive"}


@router.get(
    "/ready",
    summary="Readiness probe (PostgreSQL and Redis reachable)",
    responses={503: {"description": "A dependency is unavailable."}},
)
async def readiness_check(session: DatabaseSession) -> JSONResponse:
    checks = {"database": "connected", "redis": "connected"}

    try:
        (await session.execute(text("SELECT 1"))).scalar_one()
    except Exception:  # noqa: BLE001 - details stay in the logs only
        logger.exception("Readiness: database check failed.")
        checks["database"] = "unavailable"

    try:
        await redis_client.ping()
    except Exception:  # noqa: BLE001
        logger.exception("Readiness: redis check failed.")
        checks["redis"] = "unavailable"

    ready = all(value == "connected" for value in checks.values())
    return JSONResponse(
        status_code=200 if ready else 503,
        content={"status": "ready" if ready else "not_ready", **checks},
    )
