"""Authenticated, loopback-only, read-only Streamable HTTP transport."""
from __future__ import annotations

import asyncio
import logging
import sys
from contextvars import ContextVar
from contextlib import asynccontextmanager

from mcp.server import MCPServer
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from devbridge import __version__
from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.client_authentication import ClientAuthenticationService
from devbridge.client_registry import ClientRegistryStore
from devbridge.client_sessions import ClientSessionProvider
from devbridge.config import Settings, load_settings
from devbridge.errors import DomainError, ErrorCode
from devbridge.filesystem import ReadOnlyWorkspaceFiles
from devbridge.identity import RequestContext
from devbridge.registry_grants import RegistryWorkspaceGrantProvider
from devbridge.text_file_service import WorkspaceTextReadService
from devbridge.windows_private_state import WindowsPrivateStateDirectory
from devbridge.workspaces import Workspace, WorkspaceRegistry

logger = logging.getLogger(__name__)

_REQUEST_CONTEXT: ContextVar[RequestContext | None] = ContextVar(
    "devbridge_http_request_context", default=None
)
_MAX_BEARER_HEADER_BYTES = 512
_MAX_SESSION_HEADER_BYTES = 128
_MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024
_MAX_IN_FLIGHT_PER_CLIENT = 4
_ALLOWED_HOSTS = {"127.0.0.1:8765", "127.0.0.1", "localhost:8765", "localhost"}
_ALLOWED_ORIGINS = {"http://127.0.0.1:8765", "http://localhost:8765"}


class _ClientConcurrencyLimiter:
    """Bound simultaneous MCP requests per client without unbounded limiter state."""

    def __init__(self, limit: int = _MAX_IN_FLIGHT_PER_CLIENT) -> None:
        self._limit = limit
        self._active: dict[str, int] = {}
        self._lock = asyncio.Lock()

    async def acquire(self, client_id: str) -> bool:
        async with self._lock:
            current = self._active.get(client_id, 0)
            if current >= self._limit:
                return False
            self._active[client_id] = current + 1
            return True

    async def release(self, client_id: str) -> None:
        async with self._lock:
            current = self._active.get(client_id, 0)
            if current <= 1:
                self._active.pop(client_id, None)
            else:
                self._active[client_id] = current - 1


def _single_header(scope: Scope, name: str) -> str:
    key = name.lower().encode("ascii")
    values = [
        value
        for header_name, value in scope.get("headers", [])
        if header_name.lower() == key
    ]
    if len(values) != 1:
        raise ValueError("Required header is missing or duplicated.")
    try:
        value = values[0].decode("ascii", errors="strict")
    except UnicodeDecodeError:
        raise ValueError("Header encoding is invalid.") from None
    if not value or any(ord(char) < 0x20 or ord(char) > 0x7E for char in value):
        raise ValueError("Header value is malformed.")
    return value


def _bearer_from_scope(scope: Scope) -> str:
    value = _single_header(scope, "authorization")
    if len(value.encode("ascii")) > _MAX_BEARER_HEADER_BYTES:
        raise ValueError("Authorization header is too large.")
    scheme, separator, token = value.partition(" ")
    if scheme.lower() != "bearer" or separator != " " or not token or " " in token:
        raise ValueError("Authorization header is malformed.")
    return token


def _session_id_from_scope(scope: Scope) -> str:
    value = _single_header(scope, "x-devbridge-session")
    if len(value.encode("ascii")) > _MAX_SESSION_HEADER_BYTES:
        raise ValueError("Session header is too large.")
    return value


def _current_context() -> RequestContext:
    context = _REQUEST_CONTEXT.get()
    if context is None:
        raise DomainError(
            ErrorCode.PERMISSION_DENIED,
            "An authenticated request context is required.",
        )
    return context


class AuthenticatedMcpRequestMiddleware:
    """Authenticate every HTTP request reaching the MCP endpoint.

    The context variable is set only for the lifetime of this ASGI request. AnyIO
    copies context variables into worker threads used by synchronous MCP tools.
    """

    def __init__(self, app: ASGIApp, sessions: ClientSessionProvider) -> None:
        self._app = app
        self._sessions = sessions
        self._limiter = _ClientConcurrencyLimiter()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        try:
            host = _single_header(scope, "host").lower()
            if host not in _ALLOWED_HOSTS:
                response = JSONResponse(
                    {"error": "invalid_host", "message": "Host is not allowed."},
                    status_code=421,
                    headers={"Cache-Control": "no-store"},
                )
                await response(scope, receive, send)
                return
            origin_values = [
                value.decode("ascii", errors="strict")
                for name, value in scope.get("headers", [])
                if name.lower() == b"origin"
            ]
            if len(origin_values) > 1 or (
                origin_values and origin_values[0] not in _ALLOWED_ORIGINS
            ):
                response = JSONResponse(
                    {"error": "invalid_origin", "message": "Origin is not allowed."},
                    status_code=403,
                    headers={"Cache-Control": "no-store"},
                )
                await response(scope, receive, send)
                return
        except (ValueError, UnicodeDecodeError):
            response = JSONResponse(
                {"error": "invalid_host", "message": "Host or Origin is malformed."},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
            await response(scope, receive, send)
            return

        if scope.get("path") != "/mcp":
            await self._app(scope, receive, send)
            return

        try:
            bearer = _bearer_from_scope(scope)
            session_id = _session_id_from_scope(scope)
            context = self._sessions.authenticate_request(bearer, session_id)
        except ValueError:
            response = JSONResponse(
                {"error": "unauthorized", "message": "Authentication failed."},
                status_code=401,
                headers={"Cache-Control": "no-store"},
            )
            await response(scope, receive, send)
            return
        except DomainError as exc:
            status_code = (
                503 if exc.code is ErrorCode.OPERATION_FAILED
                else 429 if exc.code is ErrorCode.RESOURCE_LIMIT
                else 401
            )
            response = JSONResponse(
                {"error": "service_unavailable" if status_code == 503 else "resource_limit" if status_code == 429 else "unauthorized",
                 "message": "Authentication service is unavailable." if status_code == 503 else "Client request capacity is exhausted." if status_code == 429 else "Authentication failed."},
                status_code=status_code,
                headers={"Cache-Control": "no-store"},
            )
            await response(scope, receive, send)
            return
        except Exception as exc:
            logger.error("HTTP authentication boundary failed (%s).", type(exc).__name__)
            response = JSONResponse(
                {"error": "service_unavailable", "message": "Authentication service is unavailable."},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
            await response(scope, receive, send)
            return

        if not await self._limiter.acquire(context.principal_id):
            response = JSONResponse(
                {"error": "resource_limit", "message": "Client request capacity is exhausted."},
                status_code=429,
                headers={"Cache-Control": "no-store"},
            )
            await response(scope, receive, send)
            return

        token = _REQUEST_CONTEXT.set(context)
        try:
            await self._app(scope, receive, send)
        finally:
            _REQUEST_CONTEXT.reset(token)
            await self._limiter.release(context.principal_id)


def create_http_app(
    settings: Settings | None = None,
    *,
    registry_store: ClientRegistryStore | None = None,
):
    """Create the authenticated read-only HTTP app.

    Production callers omit registry_store; the verified Windows private-state
    directory is then opened and owned by the app. Tests may inject a temporary
    ClientRegistryStore, which remains owned by the caller.
    """
    settings = settings or load_settings()
    owns_registry = registry_store is None
    if registry_store is None:
        if sys.platform != "win32":
            raise RuntimeError(
                "The production HTTP runtime currently requires the protected Windows state directory."
            )
        state = WindowsPrivateStateDirectory.open_default()
        registry_store = ClientRegistryStore.from_private_state_directory(state)

    try:
        workspace_registry = WorkspaceRegistry(
            tuple(Workspace(item.name, item.root, item.enabled) for item in settings.workspaces)
        )
        sessions = ClientSessionProvider(
            ClientAuthenticationService(registry_store),
            max_sessions=128,
            max_sessions_per_client=8,
        )
        grant_provider = RegistryWorkspaceGrantProvider(registry_store)
        policy = WorkspacePolicy(
            sessions,
            (),
            dynamic_client_grants=grant_provider,
        )
        files = ReadOnlyWorkspaceFiles(workspace_registry)
        text_reader = WorkspaceTextReadService(sessions, policy, workspace_registry)

        server = MCPServer(
            settings.app_name,
            version=__version__,
            log_level=settings.log_level,
        )

        @server.tool()
        def get_server_status() -> dict[str, str]:
            """Return non-sensitive status for this authenticated HTTP runtime."""
            context = _current_context()
            return {
                "name": settings.app_name,
                "version": __version__,
                "stage": "phase-5-authenticated-read-only-http",
                "transport": context.transport.value,
                "identity_assurance": context.identity_assurance.value,
                "session_scope": "devbridge_client_session",
                "workspace_policy": "registry_backed_default_deny",
                "mutations_enabled": "false",
            }

        @server.tool()
        def list_workspaces() -> list[dict[str, str]]:
            """List only workspaces granted to the authenticated client."""
            context = _current_context()
            sessions.require_active(context)
            grants = grant_provider(context.principal_id)
            read_operations = {
                WorkspaceOperation.DIRECTORY_LIST,
                WorkspaceOperation.FILE_READ,
            }
            allowed = {
                grant.workspace
                for grant in grants
                if grant.operations.intersection(read_operations)
            }
            return [
                item for item in workspace_registry.list_workspaces()
                if item["name"] in allowed
            ]

        @server.tool()
        def list_directory(workspace: str, path: str = "") -> dict[str, object]:
            """List one directory level inside a granted workspace."""
            try:
                context = _current_context()
                policy.authorize(context, workspace, WorkspaceOperation.DIRECTORY_LIST)
                return files.list_directory(workspace, path)
            except DomainError as exc:
                return {"error": exc.code.value, "message": exc.message}

        @server.tool()
        def read_text_file(workspace: str, path: str) -> dict[str, object]:
            """Read a bounded UTF-8 text file from a granted workspace."""
            try:
                return text_reader.read_text_file(_current_context(), workspace, path)
            except DomainError as exc:
                return {"error": exc.code.value, "message": exc.message}

        @server.custom_route("/session", methods=["POST"])
        async def create_devbridge_session(request: Request) -> Response:
            try:
                content_length = request.headers.get("content-length", "0")
                if content_length not in {"", "0"} or request.headers.get("transfer-encoding"):
                    return JSONResponse(
                        {"error": "invalid_request", "message": "Session creation does not accept a body."},
                        status_code=400,
                        headers={"Cache-Control": "no-store"},
                    )
                bearer = _bearer_from_scope(request.scope)
                context = sessions.create_session(bearer)
                return JSONResponse(
                    {"session_id": context.session_id},
                    headers={"Cache-Control": "no-store"},
                )
            except ValueError:
                return JSONResponse(
                    {"error": "unauthorized", "message": "Authentication failed."},
                    status_code=401,
                    headers={"Cache-Control": "no-store"},
                )
            except DomainError as exc:
                status_code = (
                    503 if exc.code is ErrorCode.OPERATION_FAILED
                    else 429 if exc.code is ErrorCode.RESOURCE_LIMIT
                    else 401
                )
                return JSONResponse(
                    {"error": "service_unavailable" if status_code == 503 else "resource_limit" if status_code == 429 else "unauthorized",
                     "message": "Session service is unavailable." if status_code == 503 else "Session capacity is exhausted." if status_code == 429 else "Authentication failed."},
                    status_code=status_code,
                    headers={"Cache-Control": "no-store"},
                )
            except Exception as exc:
                logger.error("DevBridge session creation failed (%s).", type(exc).__name__)
                return JSONResponse(
                    {"error": "service_unavailable", "message": "Session service is unavailable."},
                    status_code=503,
                    headers={"Cache-Control": "no-store"},
                )

        @server.custom_route("/session", methods=["DELETE"])
        async def close_devbridge_session(request: Request) -> Response:
            try:
                content_length = request.headers.get("content-length", "0")
                if content_length not in {"", "0"} or request.headers.get("transfer-encoding"):
                    return JSONResponse(
                        {"error": "invalid_request", "message": "Session closure does not accept a body."},
                        status_code=400,
                        headers={"Cache-Control": "no-store"},
                    )
                bearer = _bearer_from_scope(request.scope)
                session_id = _session_id_from_scope(request.scope)
                context = sessions.authenticate_request(bearer, session_id)
                if not sessions.close_session(context):
                    raise ValueError("Session is not active.")
                return Response(status_code=204, headers={"Cache-Control": "no-store"})
            except ValueError:
                return JSONResponse(
                    {"error": "unauthorized", "message": "Authentication failed."},
                    status_code=401,
                    headers={"Cache-Control": "no-store"},
                )
            except DomainError as exc:
                status_code = 503 if exc.code is ErrorCode.OPERATION_FAILED else 401
                return JSONResponse(
                    {"error": "service_unavailable" if status_code == 503 else "unauthorized",
                     "message": "Session service is unavailable." if status_code == 503 else "Authentication failed."},
                    status_code=status_code,
                    headers={"Cache-Control": "no-store"},
                )
            except Exception as exc:
                logger.error("DevBridge session close failed (%s).", type(exc).__name__)
                return JSONResponse(
                    {"error": "service_unavailable", "message": "Session service is unavailable."},
                    status_code=503,
                    headers={"Cache-Control": "no-store"},
                )

        app = server.streamable_http_app(
            host="127.0.0.1",
            max_request_body_size=_MAX_HTTP_BODY_BYTES,
            session_idle_timeout=30 * 60,
            max_sessions=128,
        )

        @asynccontextmanager
        async def lifespan(_app):
            try:
                async with server.session_manager.run():
                    yield
            finally:
                sessions.close()
                if owns_registry:
                    registry_store.close()

        app.router.lifespan_context = lifespan
        app.state.devbridge_server = server
        app.state.devbridge_sessions = sessions
        app.state.devbridge_registry = registry_store
        return AuthenticatedMcpRequestMiddleware(app, sessions)
    except BaseException:
        if owns_registry:
            registry_store.close()
        raise


def main() -> None:
    """Run the authenticated HTTP gateway on loopback only."""
    import uvicorn

    app = create_http_app()
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8765,
        log_level="info",
        limit_concurrency=64,
        h11_max_incomplete_event_size=16 * 1024,
    )


if __name__ == "__main__":
    main()
