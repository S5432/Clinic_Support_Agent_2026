import uuid
from contextvars import ContextVar
from typing import Any


request_id_context: ContextVar[str | None] = ContextVar(
    "request_id",
    default=None,
)


class RequestIDMiddleware:
    """
    Assign a unique request ID to every HTTP request.

    The request ID is:
    - Stored in ASGI scope state.
    - Available through a ContextVar for structured logging.
    - Returned to the client using X-Request-ID.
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

        request_id = str(uuid.uuid4())

        # Make the ID available through FastAPI's request.state.
        state = scope.setdefault("state", {})
        state["request_id"] = request_id

        # Make the ID available to application logging.
        context_token = request_id_context.set(request_id)

        async def send_with_request_id(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))

                # Remove an existing header to avoid duplicates.
                headers = [
                    (name, value)
                    for name, value in headers
                    if name.lower() != b"x-request-id"
                ]

                headers.append(
                    (b"x-request-id", request_id.encode("ascii"))
                )

                message = {
                    **message,
                    "headers": headers,
                }

            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        finally:
            request_id_context.reset(context_token)