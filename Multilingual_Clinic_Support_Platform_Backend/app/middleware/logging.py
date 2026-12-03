import logging
import time
from typing import Any

logger = logging.getLogger("app.http")


class HTTPLoggingMiddleware:
    """
    Log HTTP request and response metadata.

    Sensitive request data such as passwords, tokens, cookies,
    authorization headers, and request bodies are not logged.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        start_time = time.perf_counter()

        method = scope.get("method", "UNKNOWN")
        path = scope.get("path", "/")

        state = scope.get("state", {})
        request_id = state.get("request_id")

        status_code = 500

        async def send_with_status(message: dict[str, Any]) -> None:
            nonlocal status_code

            if message["type"] == "http.response.start":
                status_code = message["status"]

            await send(message)

        try:
            await self.app(scope, receive, send_with_status)

        finally:
            duration_ms = round(
                (time.perf_counter() - start_time) * 1000,
                2,
            )

            log_data = {
                "event": "http_request",
                "method": method,
                "path": path,
                "status_code": status_code,
                "duration_ms": duration_ms,
                "request_id": request_id,
            }

            if status_code >= 500:
                logger.error("HTTP request completed", extra=log_data)
            elif status_code >= 400:
                logger.warning("HTTP request completed", extra=log_data)
            else:
                logger.info("HTTP request completed", extra=log_data)