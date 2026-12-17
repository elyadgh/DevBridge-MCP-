"""Server-owned identity and session context for local and future authenticated clients.

The local STDIO provider remains a process boundary, not vendor authentication.
A separate client-session provider may issue bearer-authenticated contexts; neither
provider accepts caller-constructed contexts.
"""
from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from devbridge.errors import DomainError, ErrorCode


LOCAL_STDIO_PRINCIPAL = "local-stdio-host"


class TransportKind(StrEnum):
    """Transport identity labels used in server-owned request contexts."""

    STDIO = "stdio"
    AUTHENTICATED_CLIENT = "authenticated_client"


class IdentityAssurance(StrEnum):
    """What the server actually knows about the request's origin."""

    LOCAL_PROCESS_BOUNDARY = "local_process_boundary"
    VERIFIED_BEARER_CREDENTIAL = "verified_bearer_credential"


@dataclass(frozen=True, slots=True)
class RequestContext:
    """Immutable server-created identity/session context."""

    principal_id: str
    session_id: str
    server_instance_id: str
    transport: TransportKind
    identity_assurance: IdentityAssurance
    created_at: float
    credential_id: str | None = None


class RequestIdentityProvider(Protocol):
    """Internal provider contract shared by local and authenticated client identities."""

    def require_active(self, context: RequestContext) -> None:
        """Reject contexts not currently owned by this provider."""

    def run_if_active(self, context: RequestContext, action: Callable[[], object]) -> object:
        """Run a bounded commit action while identity revocation is serialized."""


class LocalIdentityProvider:
    """Own exactly one local principal/session for this server process.

    Context validity uses object identity, not caller-controlled field equality.
    The context is an internal capability and must never be populated from MCP
    arguments or returned as a mutable identity input to a client.
    """

    def __init__(self) -> None:
        self._context = RequestContext(
            principal_id=LOCAL_STDIO_PRINCIPAL,
            session_id=secrets.token_urlsafe(32),
            server_instance_id=secrets.token_urlsafe(24),
            transport=TransportKind.STDIO,
            identity_assurance=IdentityAssurance.LOCAL_PROCESS_BOUNDARY,
            created_at=time.time(),
        )
        self._active = True
        self._lock = threading.RLock()

    @property
    def context(self) -> RequestContext:
        """Return the server-owned context for internal application wiring."""
        return self._context

    @property
    def is_active(self) -> bool:
        with self._lock:
            return self._active

    def require_active(self, context: RequestContext) -> None:
        """Reject forged, copied, foreign-process, or expired request contexts."""
        with self._lock:
            if not self._active or context is not self._context:
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The local request context is missing, invalid, or no longer active.",
                )

    def run_if_active(self, context: RequestContext, action: Callable[[], object]) -> object:
        """Serialize a bounded local commit against provider shutdown."""
        if not callable(action):
            raise TypeError("action must be callable.")
        with self._lock:
            self.require_active(context)
            return action()

    def close(self) -> None:
        """Revoke this process-local session after any active commit finishes."""
        with self._lock:
            self._active = False
