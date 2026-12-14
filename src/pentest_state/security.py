"""Request-level protections for a locally hosted, single-user service."""

from collections.abc import Iterable
from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class OriginCheckMiddleware:
    """Reject state-changing requests whose Origin header is not an allowed host.

    Requests without an Origin header are allowed: same-origin form posts and
    command-line clients do not send one. Browsers always send Origin on
    cross-site POSTs, which is what this blocks.
    """

    def __init__(self, app: ASGIApp, allowed_hosts: Iterable[str]) -> None:
        self.app = app
        self.allowed_hosts = frozenset(host.lower() for host in allowed_hosts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in MUTATING_METHODS:
            await self.app(scope, receive, send)
            return

        origin = Headers(scope=scope).get("origin")
        if origin is not None and not self._origin_allowed(origin):
            response = JSONResponse({"detail": "Origin not allowed"}, status_code=403)
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)

    def _origin_allowed(self, origin: str) -> bool:
        try:
            hostname = urlsplit(origin).hostname
        except ValueError:
            return False
        return hostname is not None and hostname.lower() in self.allowed_hosts


class SecurityHeadersMiddleware:
    """Set a restrictive Content-Security-Policy and stop MIME sniffing on every response.

    ``default-src 'self'`` allows only same-origin resources and forbids inline scripts.
    The one stylesheet is served from /static, so no inline style or script is needed.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message) -> None:  # noqa: ANN001
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                headers.append((b"content-security-policy", b"default-src 'self'"))
                headers.append((b"x-content-type-options", b"nosniff"))
            await send(message)

        await self.app(scope, receive, send_with_headers)
