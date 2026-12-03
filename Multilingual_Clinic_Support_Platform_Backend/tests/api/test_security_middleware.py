"""Unit tests for security headers, body-size limit and rate limiting.

These need neither PostgreSQL nor Redis (an in-memory backend is used).
"""
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.core.exception_handlers import register_exception_handlers
from app.middleware.body_limit import BodySizeLimitMiddleware
from app.middleware.rate_limit import RateLimitMiddleware
from app.middleware.request_id import RequestIDMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware


class MemoryBackend:
    def __init__(self) -> None:
        self.counts: dict[str, int] = {}

    async def hit(self, key: str, window_seconds: int) -> tuple[int, int]:
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key], window_seconds


class BrokenBackend:
    async def hit(self, key: str, window_seconds: int):
        raise ConnectionError("redis down")


def build_app(backend=None, *, requests=3, auth_requests=2, max_bytes=100) -> FastAPI:
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/api/v1/ping")
    async def ping():
        return {"ok": True}

    @app.post("/api/v1/echo")
    async def echo(request: Request):
        return {"size": len(await request.body())}

    @app.post("/api/v1/auth/login")
    async def login():
        return {"ok": True}

    for sensitive in ("forgot-password", "reset-password", "change-password"):
        app.add_api_route(
            f"/api/v1/auth/{sensitive}", login, methods=["POST"], name=sensitive
        )

    @app.get("/api/v1/health/live")
    async def live():
        return {"status": "alive"}

    # Innermost first (last added = outermost), same as app.main.
    app.add_middleware(
        RateLimitMiddleware,
        backend=backend or MemoryBackend(),
        requests=requests,
        auth_requests=auth_requests,
        window_seconds=60,
        api_prefix="/api/v1",
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=max_bytes)
    app.add_middleware(SecurityHeadersMiddleware, enable_hsts=True)
    app.add_middleware(RequestIDMiddleware)
    return app


def test_security_headers_are_present():
    response = TestClient(build_app()).get("/api/v1/ping")

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert "max-age=" in response.headers["strict-transport-security"]


def test_body_larger_than_limit_is_rejected_with_413():
    client = TestClient(build_app(max_bytes=100))

    ok = client.post("/api/v1/echo", content=b"x" * 50)
    too_big = client.post("/api/v1/echo", content=b"x" * 500)

    assert ok.status_code == 200
    assert too_big.status_code == 413
    body = too_big.json()
    assert body["error"]["code"] == "REQUEST_TOO_LARGE"
    assert body["error"]["request_id"] == too_big.headers["x-request-id"]


def test_general_rate_limit_returns_429_with_retry_after():
    client = TestClient(build_app(requests=3))

    statuses = [client.get("/api/v1/ping").status_code for _ in range(5)]

    assert statuses == [200, 200, 200, 429, 429]

    blocked = client.get("/api/v1/ping")
    assert blocked.headers["retry-after"] == "60"
    assert blocked.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"


def test_login_has_a_stricter_bucket_than_general_traffic():
    client = TestClient(build_app(requests=100, auth_requests=2))

    statuses = [client.post("/api/v1/auth/login").status_code for _ in range(4)]

    assert statuses == [200, 200, 429, 429]
    # Normal endpoints are unaffected by the login bucket.
    assert client.get("/api/v1/ping").status_code == 200


def test_password_endpoints_use_the_strict_bucket():
    for name in ("forgot-password", "reset-password", "change-password"):
        client = TestClient(build_app(requests=100, auth_requests=2))
        statuses = [client.post(f"/api/v1/auth/{name}").status_code for _ in range(3)]
        assert statuses == [200, 200, 429], name


def test_health_endpoints_are_not_rate_limited():
    client = TestClient(build_app(requests=1))

    assert all(client.get("/api/v1/health/live").status_code == 200 for _ in range(10))


def test_rate_limiter_fails_open_when_backend_is_down():
    client = TestClient(build_app(BrokenBackend()))

    assert client.get("/api/v1/ping").status_code == 200


def test_forwarded_header_is_ignored_unless_proxy_is_trusted():
    # Without trust_proxy_headers an attacker cannot dodge the limit by
    # rotating X-Forwarded-For values.
    client = TestClient(build_app(requests=1))

    client.get("/api/v1/ping", headers={"X-Forwarded-For": "9.9.9.9"})
    second = client.get("/api/v1/ping", headers={"X-Forwarded-For": "1.1.1.1"})

    assert second.status_code == 429
