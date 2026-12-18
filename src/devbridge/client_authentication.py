"""Transport-neutral verification of operator-issued client bearer credentials.

This service verifies credentials for the authenticated HTTP adapter. Session
creation and per-request binding remain the responsibility of ClientSessionProvider.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from devbridge.client_registry import ClientRegistryStore, ClientRegistryStoreError
from devbridge.credentials import parse_bearer_credential


@dataclass(frozen=True, slots=True)
class AuthenticatedClient:
    """Minimal verified identity; never contains bearer material or its digest."""

    client_id: str
    credential_id: str


class ClientAuthenticationError(RuntimeError):
    """A client credential is invalid or the verifier is unavailable."""

    def __init__(self, message: str, *, unavailable: bool = False) -> None:
        super().__init__(message)
        self.unavailable = unavailable


class ClientAuthenticationService:
    """Verify a bearer credential against the current active registry state."""

    def __init__(self, registry: ClientRegistryStore) -> None:
        if not isinstance(registry, ClientRegistryStore):
            raise TypeError("registry must be a ClientRegistryStore.")
        self._registry = registry

    def authenticate(self, bearer_token: str) -> AuthenticatedClient:
        """Return a server-verified client identity or one generic authentication error.

        The input is the token value only, without the HTTP ``Bearer`` scheme.
        This method does not create or validate a session and is not wired to MCP.
        """
        try:
            parsed = parse_bearer_credential(bearer_token)
        except ValueError:
            raise ClientAuthenticationError("Invalid client credential.") from None

        try:
            client_id = self._registry.find_active_client_for_credential(
                parsed.credential_id,
                parsed.secret_digest,
            )
        except ClientRegistryStoreError:
            raise ClientAuthenticationError(
                "Client authentication is temporarily unavailable.",
                unavailable=True,
            ) from None

        if client_id is None:
            raise ClientAuthenticationError("Invalid client credential.")
        return AuthenticatedClient(
            client_id=client_id,
            credential_id=parsed.credential_id,
        )

    def is_identity_active(self, client_id: str, credential_id: str) -> bool:
        """Revalidate the exact client/credential pair without retaining bearer material."""
        try:
            return self._registry.is_active_credential_for_client(client_id, credential_id)
        except ClientRegistryStoreError:
            raise ClientAuthenticationError(
                "Client authentication is temporarily unavailable.",
                unavailable=True,
            ) from None

    def run_if_identity_active(
        self,
        client_id: str,
        credential_id: str,
        action: Callable[[], object],
        *,
        workspace: str | None = None,
        operation: str | None = None,
    ) -> object:
        """Run a bounded commit under identity and optional exact workspace-grant lease.

        The registry serializes this callback with credential and grant mutations.
        Workspace and operation must be supplied together; remote mutations must
        use this form rather than an identity-only lease.
        """
        try:
            active, result = self._registry.run_if_identity_active(
                client_id,
                credential_id,
                action,
                workspace=workspace,
                operation=operation,
            )
        except ClientRegistryStoreError:
            raise ClientAuthenticationError(
                "Client authentication is temporarily unavailable.",
                unavailable=True,
            ) from None
        if not active:
            raise ClientAuthenticationError("Invalid client credential or workspace grant.")
        return result
