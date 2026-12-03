"""Helpers for building JSON error responses from inside ASGI middleware.

FastAPI's exception handlers do not run for errors raised by middleware, so
middleware that rejects a request builds the standard error envelope itself.
"""
import json
from typing import Any


async def send_json_error(
    scope: dict[str, Any],
    send: Any,
    *,
    status_code: int,
    code: str,
    message: str,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    request_id = (scope.get("state") or {}).get("request_id")

    body = json.dumps(
        {
            "error": {
                "code": code,
                "message": message,
                "request_id": request_id,
            }
        }
    ).encode("utf-8")

    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if request_id:
        headers.append((b"x-request-id", request_id.encode("ascii")))
    headers.extend(extra_headers or [])

    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": body})
