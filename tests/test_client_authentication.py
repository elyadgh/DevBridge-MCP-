import secrets
import sqlite3
from pathlib import Path

import pytest

from devbridge.client_authentication import (
    ClientAuthenticationError,
    ClientAuthenticationService,
)
from devbridge.client_registry import ClientRegistryStore
from devbridge.credentials import issue_credential


class Clock:
    def __init__(self) -> None:
        self.value = 1_800_000_000.0

    def __call__(self) -> float:
        return self.value


def provisioned_client(tmp_path: Path, *, expires_in: float | None = None):
    clock = Clock()
    store = ClientRegistryStore(tmp_path / "clients.sqlite3", clock=clock)
    issued = issue_credential()
    expires_at = None if expires_in is None else clock.value + expires_in
    store.provision_client(
        client_id="client-a",
        display_label="Test client",
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=expires_at,
    )
    return store, clock, issued


def test_authentication_returns_only_verified_client_identity(tmp_path: Path) -> None:
    store, _clock, issued = provisioned_client(tmp_path)

    identity = ClientAuthenticationService(store).authenticate(issued.bearer_token)

    assert identity.client_id == "client-a"
    assert identity.credential_id == issued.credential_id
    assert issued.bearer_token not in repr(identity)
    assert issued.secret_digest not in repr(identity)


def test_malformed_and_unknown_credentials_have_generic_error(tmp_path: Path) -> None:
    store, _clock, _issued = provisioned_client(tmp_path)
    verifier = ClientAuthenticationService(store)
    unknown = issue_credential()

    for token in ("not-a-token", unknown.bearer_token):
        with pytest.raises(ClientAuthenticationError, match="Invalid client credential") as error:
            verifier.authenticate(token)
        assert token not in str(error.value)


def test_wrong_secret_for_known_credential_is_rejected(tmp_path: Path) -> None:
    store, _clock, issued = provisioned_client(tmp_path)
    parts = issued.bearer_token.split(".")
    wrong_token = ".".join((parts[0], parts[1], secrets.token_urlsafe(32)))

    with pytest.raises(ClientAuthenticationError, match="Invalid client credential"):
        ClientAuthenticationService(store).authenticate(wrong_token)


def test_revoked_credential_is_rejected(tmp_path: Path) -> None:
    store, _clock, issued = provisioned_client(tmp_path)
    store.revoke_credential(issued.credential_id)

    with pytest.raises(ClientAuthenticationError, match="Invalid client credential"):
        ClientAuthenticationService(store).authenticate(issued.bearer_token)


def test_disabled_client_is_rejected(tmp_path: Path) -> None:
    store, _clock, issued = provisioned_client(tmp_path)
    store.disable_client("client-a")

    with pytest.raises(ClientAuthenticationError, match="Invalid client credential"):
        ClientAuthenticationService(store).authenticate(issued.bearer_token)


def test_expired_credential_is_rejected_at_exact_expiry_boundary(tmp_path: Path) -> None:
    store, clock, issued = provisioned_client(tmp_path, expires_in=10)
    clock.value += 10

    with pytest.raises(ClientAuthenticationError, match="Invalid client credential"):
        ClientAuthenticationService(store).authenticate(issued.bearer_token)


@pytest.mark.parametrize(
    "column,value",
    [("secret_digest", "z" * 64), ("expires_at", float("inf"))],
)
def test_corrupt_credential_record_fails_closed(
    tmp_path: Path, column: str, value: str | float
) -> None:
    store, _clock, issued = provisioned_client(tmp_path)
    path = tmp_path / "clients.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute(
            f"UPDATE client_credentials SET {column} = ? WHERE credential_id = ?",
            (value, issued.credential_id),
        )

    with pytest.raises(ClientAuthenticationError, match="temporarily unavailable") as error:
        ClientAuthenticationService(store).authenticate(issued.bearer_token)
    assert error.value.unavailable


def test_verifier_rejects_wrong_registry_type() -> None:
    with pytest.raises(TypeError, match="ClientRegistryStore"):
        ClientAuthenticationService(object())  # type: ignore[arg-type]
