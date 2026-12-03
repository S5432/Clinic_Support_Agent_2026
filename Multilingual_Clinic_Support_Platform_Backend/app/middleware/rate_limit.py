"""Redis-backed fixed-window rate limiting.

Two buckets per client IP:

* ``general`` - every API request.
* ``auth``    - credential-sensitive endpoints (login, register, refresh,
                verification).  Much stricter to slow brute-force attacks.

If Redis is unreachable the limiter *fails open* (and logs an error) so a
Redis blip does not take the whole API down; authentication itself still
fails closed because it depends on Redis.
"""
import logging
from typing import Any, Protocol

from app.middleware._responses import send_json_error

logger = logging.getLogger("app.rate_limit")

# Atomic INCR + EXPIRE + TTL.
_HIT_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return {count, ttl}
"""


class RateLimitBackend(Protocol):
    async def hit(self, key: str, window_seconds: int) -> tuple[int, int]:
        """Record one hit and return ``(count_in_window, seconds_until_reset)``."""


class RedisRateLimitBackend:
    def __init__(self, client: Any) -> None:
        self.client = client

    async def hit(self, key: str, window_seconds: int) -> tuple[int, int]:
        count, ttl = await self.client.eval(_HIT_SCRIPT, 1, key, window_seconds)
        return int(count), int(ttl)


class RateLimitMiddleware:
    def __init__(
        self,
        app: Any,
        *,
        backend: RateLimitBackend,
        requests: int,
        auth_requests: int,
        window_seconds: int,
        api_prefix: str = "",
        trust_proxy_headers: bool = False,
    ) -> None:
        self.app = app
        self.backend = backend
        self.requests = requests
        self.auth_requests = auth_requests
        self.window_seconds = window_seconds
        self.trust_proxy_headers = trust_proxy_headers

        self.exempt_prefixes = (f"{api_prefix}/health",)
        self.strict = {
            ("POST", f"{api_prefix}/auth/login"),
            ("POST", f"{api_prefix}/auth/refresh"),
            ("POST", f"{api_prefix}/auth/verify-email"),
            ("GET", f"{api_prefix}/auth/verify-email"),
            ("POST", f"{api_prefix}/auth/resend-verification"),
            ("POST", f"{api_prefix}/auth/forgot-password"),
            ("POST", f"{api_prefix}/auth/reset-password"),
            ("POST", f"{api_prefix}/auth/change-password"),
            ("POST", f"{api_prefix}/users"),
        }

    def _client_ip(self, scope: dict[str, Any]) -> str:
        if self.trust_proxy_headers:
            for name, value in scope.get("headers", []):
                if name == b"x-forwarded-for":
                    # A single trusted proxy appends the real client IP as the
                    # LAST entry; earlier entries are client-controlled.
                    parts = [p.strip() for p in value.decode("latin-1").split(",")]
                    if parts and parts[-1]:
                        return parts[-1]
        client = scope.get("client")
        return client[0] if client else "unknown"

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "").rstrip("/") or "/"
        if path.startswith(self.exempt_prefixes):
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        is_strict = (method, path) in self.strict
        bucket = "auth" if is_strict else "general"
        limit = self.auth_requests if is_strict else self.requests
        key = f"ratelimit:{bucket}:{self._client_ip(scope)}"

        try:
            count, ttl = await self.backend.hit(key, self.window_seconds)
        except Exception:  # noqa: BLE001 - deliberately fail open
            logger.exception("Rate limiter backend failed; allowing request.")
            await self.app(scope, receive, send)
            return

        remaining = max(0, limit - count)
        rate_headers = [
            (b"x-ratelimit-limit", str(limit).encode()),
            (b"x-ratelimit-remaining", str(remaining).encode()),
            (b"x-ratelimit-reset", str(ttl).encode()),
        ]

        if count > limit:
            logger.warning(
                "Rate limit exceeded",
                extra={"event": "rate_limited", "bucket": bucket, "path": path},
            )
            await send_json_error(
                scope,
                send,
                status_code=429,
                code="RATE_LIMIT_EXCEEDED",
                message="Too many requests. Please try again later.",
                extra_headers=[(b"retry-after", str(max(1, ttl)).encode()), *rate_headers],
            )
            return

        async def send_with_rate_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                message = {
                    **message,
                    "headers": [*message.get("headers", []), *rate_headers],
                }
            await send(message)

        await self.app(scope, receive, send_with_rate_headers)
