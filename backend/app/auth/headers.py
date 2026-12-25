"""Response headers applied even to authentication and validation errors."""


class SecurityHeaders:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def secured(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {key.lower() for key, _ in headers}
                additions = {
                    b"x-content-type-options": b"nosniff",
                    b"x-frame-options": b"DENY",
                    b"referrer-policy": b"no-referrer",
                }
                if scope.get("path", "").startswith("/api/"):
                    additions[b"cache-control"] = b"no-store"
                for key, value in additions.items():
                    if key not in existing:
                        headers.append((key, value))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, secured)


class StructuredHostGuard:
    """Keep Starlette's Host validation, with the application's JSON error envelope."""

    def __init__(self, app, allowed_hosts):
        self.app, self.allowed_hosts = app, allowed_hosts

    async def __call__(self, scope, receive, send):
        from starlette.middleware.trustedhost import TrustedHostMiddleware
        from starlette.responses import JSONResponse

        accepted = False

        async def allowed(inner_scope, inner_receive, inner_send):
            nonlocal accepted
            accepted = True
            await self.app(inner_scope, inner_receive, inner_send)

        async def guarded_send(message):
            if accepted or scope["type"] != "http":
                return await send(message)
            if message["type"] == "http.response.start":
                response = JSONResponse(
                    {
                        "error": {
                            "code": "invalid_host",
                            "message": "Request host is not allowed.",
                        }
                    },
                    status_code=400,
                )
                await response(scope, receive, send)

        await TrustedHostMiddleware(
            allowed, allowed_hosts=self.allowed_hosts, www_redirect=False
        )(scope, receive, guarded_send)
