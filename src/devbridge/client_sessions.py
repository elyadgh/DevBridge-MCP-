"""In-memory, server-owned sessions for independently authenticated clients.

This provider is transport-neutral and is not wired into the current STDIO server.
Every request must present its bearer credential and session ID; the credential is
revalidated for each request and at the atomic commit lease. Sessions are process-local
and never survive a restart; other processes reject revoked credentials on next use.
"""
from __future__ import annotations

import math
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from devbridge.approvals import ApprovalStore, ApprovalStoreError
from devbridge.client_authentication import (
    AuthenticatedClient,
    ClientAuthenticationError,
    ClientAuthenticationService,
)
from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import (
    IdentityAssurance,
    RequestContext,
    TransportKind,
)


DEFAULT_IDLE_TIMEOUT_SECONDS = 30 * 60
DEFAULT_ABSOLUTE_TIMEOUT_SECONDS = 8 * 60 * 60
DEFAULT_MAX_SESSIONS = 128
DEFAULT_MAX_SESSIONS_PER_CLIENT = 8
_MAX_IDLE_TIMEOUT_SECONDS = 24 * 60 * 60
_MAX_ABSOLUTE_TIMEOUT_SECONDS = 7 * 24 * 60 * 60
_MAX_SESSIONS = 4096


@dataclass(slots=True)
class _SessionState:
    context: RequestContext
    created_monotonic: float
    last_activity_monotonic: float


class ClientSessionProvider:
    """Manage opaque client sessions bound to verified client credentials.

    Session context validity uses exact object identity. The bearer token is never
    retained. When an approval store is supplied, closing one session invalidates its
    pending and approved requests. Every transport request must call ``authenticate_request`` before
    dispatch. Approved create/replace commits use ``run_if_active`` to serialize
    their side effects with registry revocation. Lifecycle administration also evicts
    matching sessions in the current process; other processes reject stale sessions
    through registry revalidation when next used.
    """

    def __init__(
        self,
        authentication: ClientAuthenticationService,
        *,
        approval_store: ApprovalStore | None = None,
        idle_timeout_seconds: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
        absolute_timeout_seconds: float = DEFAULT_ABSOLUTE_TIMEOUT_SECONDS,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        max_sessions_per_client: int = DEFAULT_MAX_SESSIONS_PER_CLIENT,
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(authentication, ClientAuthenticationService):
            raise TypeError("authentication must be a ClientAuthenticationService.")
        self._idle_timeout = self._validate_timeout(
            idle_timeout_seconds, "idle_timeout_seconds", _MAX_IDLE_TIMEOUT_SECONDS
        )
        self._absolute_timeout = self._validate_timeout(
            absolute_timeout_seconds, "absolute_timeout_seconds", _MAX_ABSOLUTE_TIMEOUT_SECONDS
        )
        if self._idle_timeout > self._absolute_timeout:
            raise ValueError("idle timeout cannot exceed absolute session timeout.")
        if (
            isinstance(max_sessions, bool)
            or not isinstance(max_sessions, int)
            or not 1 <= max_sessions <= _MAX_SESSIONS
        ):
            raise ValueError("max_sessions is outside the supported range.")
        if (
            isinstance(max_sessions_per_client, bool)
            or not isinstance(max_sessions_per_client, int)
            or not 1 <= max_sessions_per_client <= max_sessions
        ):
            raise ValueError("max_sessions_per_client is outside the supported range.")
        if not callable(monotonic_clock) or not callable(wall_clock):
            raise TypeError("session clocks must be callable.")
        if approval_store is not None and not isinstance(approval_store, ApprovalStore):
            raise TypeError("approval_store must be an ApprovalStore or None.")
        self._authentication = authentication
        self._approval_store = approval_store
        self._max_sessions = max_sessions
        self._max_sessions_per_client = max_sessions_per_client
        self._monotonic_clock = monotonic_clock
        self._wall_clock = wall_clock
        self._server_instance_id = secrets.token_urlsafe(24)
        self._sessions: dict[str, _SessionState] = {}
        self._lock = threading.RLock()
        self._closed = False

    @staticmethod
    def _validate_timeout(value: float, name: str, maximum: int) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} must be a finite positive number.")
        try:
            valid = math.isfinite(value) and 0 < value <= maximum
        except OverflowError:
            valid = False
        if not valid:
            raise ValueError(f"{name} must be a finite positive number no greater than {maximum}.")
        return float(value)

    def _read_clocks(self) -> tuple[float, float]:
        try:
            monotonic_now = self._monotonic_clock()
            wall_now = self._wall_clock()
            valid = (
                not isinstance(monotonic_now, bool)
                and isinstance(monotonic_now, (int, float))
                and math.isfinite(monotonic_now)
                and not isinstance(wall_now, bool)
                and isinstance(wall_now, (int, float))
                and math.isfinite(wall_now)
            )
        except (OverflowError, TypeError, ValueError):
            valid = False
        if not valid:
            raise DomainError(ErrorCode.OPERATION_FAILED, "Client session clock is unavailable.")
        return float(monotonic_now), float(wall_now)

    def _authenticate_token(self, bearer_token: str) -> AuthenticatedClient:
        try:
            return self._authentication.authenticate(bearer_token)
        except ClientAuthenticationError as exc:
            if exc.unavailable:
                raise DomainError(
                    ErrorCode.OPERATION_FAILED,
                    "Client authentication service is unavailable.",
                ) from None
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The authenticated client session is invalid.",
            ) from None

    def _ensure_open(self) -> None:
        if self._closed:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Client session is no longer active.")

    def _prune_expired_locked(self, now: float) -> None:
        expired = [
            session_id
            for session_id, state in self._sessions.items()
            if now - state.last_activity_monotonic >= self._idle_timeout
            or now - state.created_monotonic >= self._absolute_timeout
        ]
        for session_id in expired:
            self._sessions.pop(session_id, None)

    def _discard_if_credential_inactive_locked(
        self,
        session_id: str,
        state: _SessionState,
    ) -> bool:
        """Release capacity for a session whose bound credential is no longer active."""
        try:
            active = self._authentication.is_identity_active(
                state.context.principal_id,
                state.context.credential_id or "",
            )
        except ClientAuthenticationError:
            return False
        if not active:
            self._sessions.pop(session_id, None)
        return True

    def _prune_inactive_locked(self, client_id: str | None = None) -> None:
        """Reclaim revoked/expired sessions when session capacity is under pressure."""
        for session_id, state in tuple(self._sessions.items()):
            if client_id is not None and state.context.principal_id != client_id:
                continue
            if not self._discard_if_credential_inactive_locked(session_id, state):
                return

    def create_session(self, bearer_token: str) -> RequestContext:
        """Authenticate a credential and create one process-local session."""
        client = self._authenticate_token(bearer_token)
        try:
            still_active = self._authentication.is_identity_active(
                client.client_id,
                client.credential_id,
            )
        except ClientAuthenticationError as exc:
            if exc.unavailable:
                raise DomainError(
                    ErrorCode.OPERATION_FAILED,
                    "Client authentication service is unavailable.",
                ) from None
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The authenticated client session is invalid.",
            ) from None
        if not still_active:
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The authenticated client session is invalid.",
            )
        now, wall_now = self._read_clocks()
        context = RequestContext(
            principal_id=client.client_id,
            session_id=secrets.token_urlsafe(32),
            server_instance_id=self._server_instance_id,
            transport=TransportKind.AUTHENTICATED_CLIENT,
            identity_assurance=IdentityAssurance.VERIFIED_BEARER_CREDENTIAL,
            created_at=wall_now,
            credential_id=client.credential_id,
        )
        with self._lock:
            self._ensure_open()
            self._prune_expired_locked(now)
            client_count = sum(
                1 for state in self._sessions.values()
                if state.context.principal_id == client.client_id
            )
            if client_count >= self._max_sessions_per_client:
                self._prune_inactive_locked(client.client_id)
                client_count = sum(
                    1 for state in self._sessions.values()
                    if state.context.principal_id == client.client_id
                )
            if len(self._sessions) >= self._max_sessions:
                self._prune_inactive_locked()
                client_count = sum(
                    1 for state in self._sessions.values()
                    if state.context.principal_id == client.client_id
                )
            if (
                len(self._sessions) >= self._max_sessions
                or client_count >= self._max_sessions_per_client
            ):
                raise DomainError(
                    ErrorCode.RESOURCE_LIMIT,
                    "Client session capacity is exhausted.",
                )
            self._sessions[context.session_id] = _SessionState(context, now, now)
        return context

    def authenticate_request(self, bearer_token: str, session_id: str) -> RequestContext:
        """Validate bearer credential and bind it to one existing session."""
        if (
            not isinstance(session_id, str)
            or not session_id
            or len(session_id) > 128
            or any(ord(char) < 0x21 for char in session_id)
        ):
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The authenticated client session is invalid.",
            )
        try:
            client = self._authenticate_token(bearer_token)
        except DomainError:
            with self._lock:
                state = self._sessions.get(session_id)
                if state is not None:
                    self._discard_if_credential_inactive_locked(session_id, state)
            raise
        now, _wall_now = self._read_clocks()
        with self._lock:
            self._ensure_open()
            self._prune_expired_locked(now)
            state = self._sessions.get(session_id)
            if state is None:
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session is invalid.",
                )
            if (
                state.context.principal_id != client.client_id
                or state.context.credential_id != client.credential_id
            ):
                self._discard_if_credential_inactive_locked(session_id, state)
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session is invalid.",
                )
            state.last_activity_monotonic = now
            return state.context

    def require_active(self, context: RequestContext) -> None:
        """Validate exact session context and recheck current credential revocation/expiry."""
        if not isinstance(context, RequestContext):
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The authenticated client session is invalid.",
            )
        now, _wall_now = self._read_clocks()
        with self._lock:
            self._ensure_open()
            self._prune_expired_locked(now)
            state = self._sessions.get(context.session_id)
            if state is None or state.context is not context:
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session is invalid.",
                )
            try:
                active = self._authentication.is_identity_active(
                    context.principal_id,
                    context.credential_id or "",
                )
            except ClientAuthenticationError as exc:
                if exc.unavailable:
                    raise DomainError(
                        ErrorCode.OPERATION_FAILED,
                        "Client authentication service is unavailable.",
                    ) from None
                self._sessions.pop(context.session_id, None)
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session is invalid.",
                ) from None
            if not active:
                self._sessions.pop(context.session_id, None)
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session is invalid.",
                )
            state.last_activity_monotonic = now

    def run_if_active(self, context: RequestContext, action: Callable[[], object]) -> object:
        """Run a bounded commit while session closure and credential revocation are serialized."""
        if not isinstance(context, RequestContext) or not callable(action):
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The authenticated client session is invalid.",
            )
        now, _wall_now = self._read_clocks()
        with self._lock:
            self._ensure_open()
            self._prune_expired_locked(now)
            state = self._sessions.get(context.session_id)
            if state is None or state.context is not context:
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session is invalid.",
                )
            try:
                result = self._authentication.run_if_identity_active(
                    context.principal_id,
                    context.credential_id or "",
                    action,
                )
            except ClientAuthenticationError as exc:
                if exc.unavailable:
                    raise DomainError(
                        ErrorCode.OPERATION_FAILED,
                        "Client authentication service is unavailable.",
                    ) from None
                self._sessions.pop(context.session_id, None)
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session is invalid.",
                ) from None
            finished_at, _finished_wall_now = self._read_clocks()
            state.last_activity_monotonic = finished_at
            return result

    def run_if_workspace_operation_active(
        self,
        context: RequestContext,
        workspace: str,
        operation: str,
        action: Callable[[], object],
    ) -> object:
        """Run a bounded commit under session, credential and exact-grant leases.

        The SQLite registry transaction serializes the callback with grant changes,
        credential rotation/revocation and client disablement. The exact server-owned
        session is held active for the entire callback.
        """
        if (
            not isinstance(context, RequestContext)
            or not isinstance(workspace, str)
            or not workspace
            or not isinstance(operation, str)
            or not operation
            or not callable(action)
        ):
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The authenticated client session is invalid.",
            )
        now, _wall_now = self._read_clocks()
        with self._lock:
            self._ensure_open()
            self._prune_expired_locked(now)
            state = self._sessions.get(context.session_id)
            if state is None or state.context is not context:
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session is invalid.",
                )
            try:
                result = self._authentication.run_if_identity_active(
                    context.principal_id,
                    context.credential_id or "",
                    action,
                    workspace=workspace,
                    operation=operation,
                )
            except ClientAuthenticationError as exc:
                if exc.unavailable:
                    raise DomainError(
                        ErrorCode.OPERATION_FAILED,
                        "Client authentication service is unavailable.",
                    ) from None
                self._sessions.pop(context.session_id, None)
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client session or workspace grant is invalid.",
                ) from None
            finished_at, _finished_wall_now = self._read_clocks()
            state.last_activity_monotonic = finished_at
            return result

    def invalidate_client_sessions(
        self,
        client_id: str,
        *,
        except_credential_id: str | None = None,
    ) -> int:
        """Evict this process's sessions for a client after credential lifecycle changes.

        Other processes may retain inert entries until their next request; registry
        authentication and commit leases still reject any revoked identity.
        """
        if (
            not isinstance(client_id, str)
            or not client_id
            or len(client_id) > 128
            or any(ord(char) < 0x20 for char in client_id)
        ):
            raise ValueError("client_id is invalid.")
        if except_credential_id is not None and (
            not isinstance(except_credential_id, str)
            or not except_credential_id
            or len(except_credential_id) > 128
            or any(ord(char) < 0x20 for char in except_credential_id)
        ):
            raise ValueError("except_credential_id is invalid.")
        with self._lock:
            removed = [
                session_id
                for session_id, state in self._sessions.items()
                if state.context.principal_id == client_id
                and state.context.credential_id != except_credential_id
            ]
            for session_id in removed:
                self._sessions.pop(session_id, None)
            return len(removed)

    def close_session(self, context: RequestContext) -> bool:
        """Close a session only when given its exact server-owned context object."""
        if not isinstance(context, RequestContext):
            return False
        with self._lock:
            state = self._sessions.get(context.session_id)
            if state is None or state.context is not context:
                return False
            del self._sessions[context.session_id]
        if self._approval_store is not None:
            try:
                self._approval_store.invalidate_session_approvals(
                    context.principal_id,
                    context.session_id,
                )
            except ApprovalStoreError:
                # The session is already gone, so its approvals cannot be committed.
                raise DomainError(
                    ErrorCode.OPERATION_FAILED,
                    "Session closed, but outstanding approvals could not be invalidated.",
                ) from None
        return True

    @property
    def active_session_count(self) -> int:
        now, _wall_now = self._read_clocks()
        with self._lock:
            self._prune_expired_locked(now)
            self._prune_inactive_locked()
            return len(self._sessions)

    def close(self) -> None:
        """Revoke every in-memory session owned by this provider."""
        with self._lock:
            self._closed = True
            self._sessions.clear()

    def __enter__(self) -> ClientSessionProvider:
        with self._lock:
            self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
