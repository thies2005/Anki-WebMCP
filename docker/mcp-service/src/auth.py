"""Per-user token authentication middleware for the MCP endpoints.

Every MCP account carries its own randomly-generated token (managed by
:class:`src.users.UserStore`); the middleware resolves a presented token to
exactly one account via ``UserStore.authenticate_token`` and stashes the
authenticated username on ``request.state.username``. The MCP tool wrappers
read it back through the SDK's tool ``Context``
(``ctx.request_context.request.state``) — Starlette backs ``request.state``
with the shared ASGI ``scope["state"]`` dict, so the value survives into the
SDK's session task even though tool handlers execute outside the HTTP
request's task. See the Task 5 report for the verification trail.
"""

import asyncio
import logging
import time
from typing import List, Optional

from starlette.requests import Request
from starlette.responses import JSONResponse

from .config import Settings, get_settings
from .oauth import OAuthStore, public_base_url
from .users import UserStore

logger = logging.getLogger("anki_mcp.auth")

MCP_BODY_READ_TIMEOUT_SECONDS = 30.0

# OAuth 2.1 endpoints (src/oauth.py) are exempt as well: discovery metadata is
# public by design, /register mints only a client record, /oauth/authorize
# enforces the portal session cookie itself, and /oauth/token authenticates
# through PKCE-proven codes and rotating refresh tokens instead of bearer
# tokens. Kept as a separate named set so the route/exempt parity test can
# pin both groups against the registered route table.
OAUTH_AUTH_PATHS = frozenset(
    {
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
        "/register",
        "/oauth/authorize",
        "/oauth/token",
    }
)

# Web routes authenticate with session cookies and run their own CSRF checks
# (Task 2/4), so the bearer-token middleware must not guard them. Kept as an
# explicit allowlist so a newly added route is protected by default.
WEB_AUTH_PATHS = frozenset(
    {
        "/",
        "/login",
        "/logout",
        "/static/app.css",
        "/static/app.js",
        "/portal/password",
        "/portal/regenerate-token",
        "/portal/credentials",
        "/portal/credentials/disconnect",
        "/portal/credentials/test",
        "/portal/oauth/revoke",
        "/portal/sync",
        "/portal/backup/create",
        "/portal/backup/confirm",
        "/portal/backup/restore",
        "/portal/backup/download",
        "/portal/tools",
        "/portal/tools/disabled",
        "/admin",
        "/admin/create-user",
        "/admin/reset-password",
        "/admin/regenerate-token",
        "/admin/set-role",
        "/admin/delete-user",
        "/admin/tool-rules",
        "/admin/maintenance",
        *OAUTH_AUTH_PATHS,
    }
)


def _bearer_challenge(request: Request, configured_base_url: str = "") -> str:
    """RFC 9728 WWW-Authenticate challenge for a rejected MCP request.

    OAuth-capable clients (claude.ai connectors) read ``resource_metadata``
    from this header to discover the authorization server that can mint them
    a token; plain API-key clients ignore the extra parameter harmlessly.
    """
    return (
        "Bearer resource_metadata="
        f'"{public_base_url(request, configured_base_url)}/.well-known/oauth-protected-resource"'
    )


class AuthMiddleware:
    """Pure-ASGI authentication middleware for the MCP endpoint.

    Authentication is mandatory and has no configuration switch: constructing
    without a :class:`UserStore` raises, so the endpoint can never serve
    unauthenticated. Pure ASGI avoids ``BaseHTTPMiddleware`` stream buffering
    and per-request task overhead on SSE/streamable-HTTP traffic.
    """

    def __init__(
        self,
        app,
        store: UserStore,
        settings: Optional[Settings] = None,
        session_guard=None,
        oauth_store: Optional[OAuthStore] = None,
    ):
        if store is None:
            raise ValueError(
                "AuthMiddleware requires a UserStore. Refusing to serve an "
                "MCP endpoint that could never authenticate anybody."
            )
        self.app = app
        self.store = store
        self.settings = settings or get_settings()
        self.session_guard = session_guard
        self.oauth_store = oauth_store

    def _matches_mcp_path(self, path: str) -> bool:
        if self.session_guard is None:
            return False
        stripped = (self.session_guard.mcp_path or "").strip().strip("/")
        mcp_base = f"/{stripped}" if stripped else "/"
        if mcp_base == "/":
            return path != "/health" and path not in WEB_AUTH_PATHS
        return path == mcp_base or path.startswith(mcp_base + "/")

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive=receive)
        path = request.url.path
        if path == "/health" or path in WEB_AUTH_PATHS:
            await self.app(scope, receive, send)
            return

        provided_token = self._extract_token(request)
        if not provided_token:
            logger.warning("Rejected unauthenticated request to %r: missing token", path)
            res = JSONResponse(
                status_code=401,
                content={
                    "error": "Unauthorized: Missing authentication token (Authorization: Bearer <token> or X-API-Key)"
                },
                headers={
                    "WWW-Authenticate": _bearer_challenge(request, self.settings.public_base_url)
                },
            )
            await res(scope, receive, send)
            return

        # 1. Personal static MCP token (constant-time sha256 scan).
        user = self.store.authenticate_token(provided_token)
        auth_binding = user.token_hash if user is not None else ""

        # 2. Expiring, per-grant revocable OAuth access token (when OAuth enabled).
        # OAuth access tokens check created_at and tokens_invalid_before only
        # (web logout sessions_invalid_before does not kill connected OAuth apps).
        if user is None and self.oauth_store is not None:
            grant = self.oauth_store.authenticate_access_token(provided_token)
            if grant is not None:
                candidate = self.store.get_user(grant["username"])
                if candidate is not None:
                    epoch = max(
                        float(candidate.created_at or 0.0),
                        float(candidate.tokens_invalid_before or 0.0),
                    )
                    if float(grant.get("created_at") or 0.0) >= epoch:
                        user = candidate
                        auth_binding = f"oauth:{grant.get('grant_id', '')}"

        if user is None:
            logger.warning("Rejected request to %r: invalid token provided", path)
            res = JSONResponse(
                status_code=401,
                content={"error": "Unauthorized: Invalid authentication token"},
                headers={
                    "WWW-Authenticate": _bearer_challenge(request, self.settings.public_base_url)
                },
            )
            await res(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state["username"] = user.username
        state["user"] = user
        state["auth_binding"] = auth_binding

        if self._matches_mcp_path(path):
            max_body_bytes = self.settings.mcp_max_body_bytes
            raw_cl = request.headers.get("content-length")
            if raw_cl is not None:
                try:
                    cl_val = int(raw_cl)
                except ValueError:
                    res = JSONResponse(
                        status_code=400,
                        content={"error": "Invalid Content-Length header"},
                    )
                    await res(scope, receive, send)
                    return
                if cl_val < 0:
                    res = JSONResponse(
                        status_code=400,
                        content={"error": "Invalid Content-Length header"},
                    )
                    await res(scope, receive, send)
                    return
                if cl_val > max_body_bytes:
                    res = JSONResponse(
                        status_code=413,
                        content={"error": "Request body too large"},
                    )
                    await res(scope, receive, send)
                    return

            effective_receive = receive
            if request.method in ("POST", "PUT", "PATCH"):
                chunks: List[bytes] = []
                total = 0
                deadline = time.monotonic() + MCP_BODY_READ_TIMEOUT_SECONDS
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise asyncio.TimeoutError()
                        message = await asyncio.wait_for(receive(), timeout=remaining)
                        msg_type = message.get("type")
                        if msg_type == "http.disconnect":
                            return
                        if msg_type != "http.request":
                            continue
                        chunk = message.get("body", b"")
                        total += len(chunk)
                        if total > max_body_bytes:
                            res = JSONResponse(
                                status_code=413,
                                content={"error": "Request body too large"},
                            )
                            await res(scope, receive, send)
                            return
                        if chunk:
                            chunks.append(chunk)
                        if not message.get("more_body", False):
                            break
                except asyncio.TimeoutError:
                    res = JSONResponse(
                        status_code=408,
                        content={"error": "Request body read timed out"},
                    )
                    await res(scope, receive, send)
                    return

                buffered_body = b"".join(chunks)
                sent_body = False

                async def _replay_receive():
                    nonlocal sent_body
                    if not sent_body:
                        sent_body = True
                        return {"type": "http.request", "body": buffered_body, "more_body": False}
                    return await receive()

                effective_receive = _replay_receive

            await self.session_guard.handle_asgi(scope, effective_receive, send, self.app)
            return
        await self.app(scope, receive, send)

    @staticmethod
    def _extract_token(request: Request) -> Optional[str]:
        # 1. Authorization: Bearer <token>
        auth_header = request.headers.get("Authorization")
        if auth_header:
            parts = auth_header.strip().split()
            if len(parts) == 2 and parts[0].lower() == "bearer":
                return parts[1]

        # 2. X-API-Key: <token>
        api_key_header = request.headers.get("X-API-Key")
        if api_key_header:
            return api_key_header.strip()

        return None
