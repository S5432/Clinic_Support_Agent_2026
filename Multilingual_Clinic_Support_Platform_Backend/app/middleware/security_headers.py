from typing import Any

# Interactive documentation needs inline scripts / CDN assets, so the strict
# API CSP is not applied to these paths.
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


class SecurityHeadersMiddleware:
    """Add defensive HTTP headers to every response.

    Existing headers set by a route are never overwritten.
    """

    def __init__(self, app: Any, *, enable_hsts: bool = False) -> None:
        self.app = app
        self.enable_hsts = enable_hsts

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        is_docs = path.startswith(_DOCS_PATHS)

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {name.lower() for name, _ in headers}

                def add(name: bytes, value: bytes) -> None:
                    if name not in present:
                        headers.append((name, value))
                        present.add(name)

                add(b"x-content-type-options", b"nosniff")
                add(b"x-frame-options", b"DENY")
                add(b"referrer-policy", b"no-referrer")
                add(
                    b"permissions-policy",
                    b"geolocation=(), microphone=(), camera=()",
                )

                if not is_docs:
                    add(
                        b"content-security-policy",
                        b"default-src 'none'; frame-ancestors 'none'",
                    )
                    # API responses contain per-user data: never cache them.
                    add(b"cache-control", b"no-store")

                if self.enable_hsts:
                    add(
                        b"strict-transport-security",
                        b"max-age=31536000; includeSubDomains",
                    )

                message = {**message, "headers": headers}

            await send(message)

        await self.app(scope, receive, send_with_headers)
