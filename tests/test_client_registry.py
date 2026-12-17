import hashlib
import sqlite3
import threading
from pathlib import Path

import pytest

from devbridge.client_registry import (
    ClientCredentialRecord,
    ClientRegistryConflict,
    ClientRegistryStore,
    ClientRegistryStoreError,
    ClientStatus,
)


class Clock:
    def __init__(self) -> None:
        self.value = 1_800_000_000.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def make_store(tmp_path: Path, clock=None) -> ClientRegistryStore:
    return ClientRegistryStore(tmp_path / "state" / "clients.sqlite3", clock=clock or Clock())


def test_client_registry_creates_default_deny_client_and_schema(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    client = store.create_client("client-a", "Build agent")

    assert client.client_id == "client-a"
    assert client.display_label == "Build agent"
    assert client.status is ClientStatus.ACTIVE
    assert store.get_workspace_grants("client-a") == ()

    with sqlite3.connect(tmp_path / "state" / "clients.sqlite3") as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert {
        "clients",
        "client_credentials",
        "client_workspace_grants",
        "client_registry_audit",
    }.issubset(tables)


def test_duplicate_client_is_rejected(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")

    with pytest.raises(ClientRegistryConflict, match="already exists"):
        store.create_client("client-a")


def test_credential_store_accepts_only_digest_and_never_persists_secret(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    secret = "example-raw-token-that-must-never-be-stored"
    record = store.add_credential(
        client_id="client-a",
        credential_id="cred-a",
        secret_digest=digest(secret),
    )

    assert isinstance(record, ClientCredentialRecord)
    assert record.secret_digest == digest(secret)
    with pytest.raises(ValueError, match="SHA-256"):
        store.add_credential(
            client_id="client-a",
            credential_id="cred-b",
            secret_digest=secret,
        )

    raw_database = (tmp_path / "state" / "clients.sqlite3").read_bytes()
    assert secret.encode("utf-8") not in raw_database
    assert digest(secret).encode("ascii") in raw_database
    assert ClientRegistryStore.verify_secret_digest(digest(secret), digest(secret))
    assert not ClientRegistryStore.verify_secret_digest(digest(secret), digest("wrong"))


def test_only_one_unrevoked_credential_and_rotation_revokes_old_one(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    old = store.add_credential(
        client_id="client-a",
        credential_id="cred-old",
        secret_digest=digest("old-secret"),
    )

    with pytest.raises(ClientRegistryConflict, match="conflicts"):
        store.add_credential(
            client_id="client-a",
            credential_id="cred-other",
            secret_digest=digest("other-secret"),
        )

    new = store.rotate_credential(
        client_id="client-a",
        credential_id="cred-new",
        secret_digest=digest("new-secret"),
    )
    assert old.credential_id == "cred-old"
    assert store.get_credential("cred-old").revoked_at is not None
    assert new.revoked_at is None
    assert store.get_credential("cred-new").secret_digest == digest("new-secret")


def test_expired_credential_is_retired_before_adding_replacement(tmp_path: Path) -> None:
    clock = Clock()
    store = make_store(tmp_path, clock)
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-expired",
        secret_digest=digest("expired-secret"),
        expires_at=clock() + 1,
    )
    clock.advance(2)

    replacement = store.add_credential(
        client_id="client-a",
        credential_id="cred-current",
        secret_digest=digest("current-secret"),
    )
    assert replacement.revoked_at is None
    assert store.get_credential("cred-expired").revoked_at == clock()


def test_revocation_and_client_disable_are_idempotent_and_fail_closed(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-a",
        secret_digest=digest("secret-a"),
    )

    store.revoke_credential("cred-a")
    store.revoke_credential("cred-a")
    store.disable_client("client-a")
    store.disable_client("client-a")

    assert store.get_client("client-a").status is ClientStatus.DISABLED
    assert store.get_credential("cred-a").revoked_at is not None
    with pytest.raises(ClientRegistryConflict, match="Active client"):
        store.add_credential(
            client_id="client-a",
            credential_id="cred-b",
            secret_digest=digest("secret-b"),
        )


def test_workspace_grants_are_closed_deterministic_and_atomic(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    first = store.set_workspace_grants(
        "client-a",
        {
            "project-b": ["file.read", "directory.list"],
            "project-a": ["file.read"],
        },
    )
    second = store.set_workspace_grants(
        "client-a",
        {
            "project-a": ["file.read"],
            "project-b": ["directory.list", "file.read"],
        },
    )

    assert first == second
    assert [grant.workspace for grant in store.get_workspace_grants("client-a")] == [
        "project-a",
        "project-b",
    ]
    with pytest.raises(ValueError, match="known operations"):
        store.set_workspace_grants("client-a", {"project": ["shell.execute"]})
    assert store.set_workspace_grants("client-a", {}) != first
    assert store.get_workspace_grants("client-a") == ()


def test_grants_cannot_be_changed_for_disabled_or_unknown_client(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    with pytest.raises(ClientRegistryConflict, match="Active client"):
        store.set_workspace_grants("missing", {"project": ["file.read"]})
    store.create_client("client-a")
    store.disable_client("client-a")
    with pytest.raises(ClientRegistryConflict, match="Active client"):
        store.set_workspace_grants("client-a", {"project": ["file.read"]})
    with pytest.raises(ClientRegistryConflict, match="Active client"):
        store.get_workspace_grants("client-a")


def test_identity_commit_lease_checks_current_workspace_grant_atomically(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-a",
        secret_digest=digest("secret-a"),
    )
    store.set_workspace_grants("client-a", {"project-a": ["file.read"]})

    called: list[str] = []
    allowed, result = store.run_if_identity_active(
        "client-a",
        "cred-a",
        lambda: called.append("allowed") or "read",
        workspace="project-a",
        operation="file.read",
    )
    assert allowed is True
    assert result == "read"
    assert called == ["allowed"]

    called.clear()
    allowed, result = store.run_if_identity_active(
        "client-a",
        "cred-a",
        lambda: called.append("denied"),
        workspace="project-a",
        operation="file.create",
    )
    assert allowed is False
    assert result is None
    assert called == []

    store.set_workspace_grants("client-a", {})
    allowed, result = store.run_if_identity_active(
        "client-a",
        "cred-a",
        lambda: called.append("stale-grant"),
        workspace="project-a",
        operation="file.read",
    )
    assert allowed is False
    assert result is None
    assert called == []


def test_workspace_grant_update_waits_for_active_authorized_commit_lease(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-a",
        secret_digest=digest("secret-a"),
    )
    store.set_workspace_grants("client-a", {"project-a": ["file.create"]})

    lease_entered = threading.Event()
    release_lease = threading.Event()
    grant_update_started = threading.Event()
    grant_update_finished = threading.Event()
    lease_results: list[tuple[bool, object | None]] = []

    def protected_action() -> str:
        lease_entered.set()
        assert release_lease.wait(3)
        return "committed"

    def run_lease() -> None:
        lease_results.append(
            store.run_if_identity_active(
                "client-a",
                "cred-a",
                protected_action,
                workspace="project-a",
                operation="file.create",
            )
        )

    def remove_grant() -> None:
        grant_update_started.set()
        store.set_workspace_grants("client-a", {})
        grant_update_finished.set()

    lease_thread = threading.Thread(target=run_lease)
    lease_thread.start()
    assert lease_entered.wait(3)

    update_thread = threading.Thread(target=remove_grant)
    update_thread.start()
    assert grant_update_started.wait(3)
    assert not grant_update_finished.wait(0.1)

    release_lease.set()
    lease_thread.join(timeout=3)
    update_thread.join(timeout=3)

    assert not lease_thread.is_alive()
    assert not update_thread.is_alive()
    assert lease_results == [(True, "committed")]
    assert grant_update_finished.is_set()
    assert store.get_workspace_grants("client-a") == ()


def test_identity_commit_lease_validates_workspace_and_operation_pair(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-a",
        secret_digest=digest("secret-a"),
    )

    with pytest.raises(ValueError, match="supplied together"):
        store.run_if_identity_active(
            "client-a", "cred-a", lambda: None, workspace="project-a"
        )
    with pytest.raises(ValueError, match="known workspace operation"):
        store.run_if_identity_active(
            "client-a",
            "cred-a",
            lambda: None,
            workspace="project-a",
            operation="shell.execute",
        )


def test_audit_contains_events_but_not_credential_material(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    secret_digest = digest("secret-to-protect")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-a",
        secret_digest=secret_digest,
    )
    store.set_workspace_grants("client-a", {"project": ["file.read"]})
    events = store.audit_events("client-a")

    assert [event["event"] for event in events] == [
        "client_created",
        "credential_created",
        "workspace_grants_replaced",
    ]
    assert secret_digest not in repr(events)
    assert "secret-to-protect" not in repr(events)


def test_unknown_database_schema_version_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "clients.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA user_version = 99")

    with pytest.raises(ClientRegistryStoreError, match="Unsupported"):
        ClientRegistryStore(path)


def test_database_symlink_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "target.sqlite3"
    target.touch()
    link = tmp_path / "clients.sqlite3"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable in this environment.")

    with pytest.raises(ClientRegistryStoreError, match="symbolic link"):
        ClientRegistryStore(link)


def test_corrupt_workspace_grant_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "state" / "clients.sqlite3"
    store = ClientRegistryStore(path)
    store.create_client("client-a")
    store.set_workspace_grants("client-a", {"project": ["file.read"]})
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE client_workspace_grants SET operations_json = ? WHERE client_id = ?",
            ('[{"unexpected":"object"}]', "client-a"),
        )

    with pytest.raises(ClientRegistryStoreError, match="unsupported operations"):
        store.get_workspace_grants("client-a")


def test_provision_client_is_atomic_and_creates_first_credential(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    client, credential = store.provision_client(
        client_id="client-a",
        display_label="Operator provisioned",
        credential_id="cred-a",
        secret_digest=digest("secret-a"),
        expires_at=1_800_000_100.0,
    )

    assert client.status is ClientStatus.ACTIVE
    assert credential.client_id == client.client_id
    assert store.audit_events("client-a")[-2]["event"] == "client_created"
    assert store.audit_events("client-a")[-1]["event"] == "credential_created"


def test_provision_client_rolls_back_when_credential_conflicts(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.create_client("existing")
    store.add_credential(
        client_id="existing",
        credential_id="cred-existing",
        secret_digest=digest("already-used"),
    )

    with pytest.raises(ClientRegistryConflict, match="conflicts"):
        store.provision_client(
            client_id="must-rollback",
            display_label="",
            credential_id="cred-new",
            secret_digest=digest("already-used"),
            expires_at=None,
        )

    with pytest.raises(ClientRegistryConflict, match="does not exist"):
        store.get_client("must-rollback")


@pytest.mark.parametrize("expiry", [float("nan"), float("inf"), float("-inf"), True])
def test_non_finite_or_boolean_credential_expiry_is_rejected(
    tmp_path: Path, expiry: float
) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    with pytest.raises(ValueError, match="finite future timestamp"):
        store.add_credential(
            client_id="client-a",
            credential_id="cred-a",
            secret_digest=digest("secret-a"),
            expires_at=expiry,
        )


@pytest.mark.parametrize("expiry", [float("nan"), float("inf"), float("-inf"), True])
def test_provision_client_rejects_invalid_expiry_atomically(
    tmp_path: Path, expiry: float
) -> None:
    store = make_store(tmp_path)
    with pytest.raises(ValueError, match="finite future timestamp"):
        store.provision_client(
            client_id="client-a",
            display_label="",
            credential_id="cred-a",
            secret_digest=digest("secret-a"),
            expires_at=expiry,
        )
    with pytest.raises(ClientRegistryConflict, match="does not exist"):
        store.get_client("client-a")


@pytest.mark.parametrize("expiry", [float("nan"), float("inf"), float("-inf"), True])
def test_rotation_rejects_invalid_expiry_without_revoking_existing_credential(
    tmp_path: Path, expiry: float
) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-old",
        secret_digest=digest("secret-old"),
    )

    with pytest.raises(ValueError, match="finite future timestamp"):
        store.rotate_credential(
            client_id="client-a",
            credential_id="cred-new",
            secret_digest=digest("secret-new"),
            expires_at=expiry,
        )

    assert store.get_credential("cred-old").revoked_at is None
    with pytest.raises(ClientRegistryConflict, match="does not exist"):
        store.get_credential("cred-new")



def test_commit_lease_serializes_cross_thread_credential_revocation(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-a",
        secret_digest=digest("secret-a"),
    )
    action_started = threading.Event()
    allow_action_to_finish = threading.Event()
    revocation_finished = threading.Event()
    lease_results: list[tuple[bool, object | None]] = []

    def protected_action() -> str:
        action_started.set()
        assert allow_action_to_finish.wait(timeout=3)
        return "committed"

    def acquire_lease() -> None:
        lease_results.append(
            store.run_if_identity_active("client-a", "cred-a", protected_action)
        )

    def revoke() -> None:
        store.revoke_credential("cred-a")
        revocation_finished.set()

    worker = threading.Thread(target=acquire_lease)
    worker.start()
    assert action_started.wait(timeout=3)

    revoker = threading.Thread(target=revoke)
    revoker.start()
    assert not revocation_finished.wait(timeout=0.1)

    allow_action_to_finish.set()
    worker.join(timeout=3)
    revoker.join(timeout=3)

    assert not worker.is_alive()
    assert not revoker.is_alive()
    assert lease_results == [(True, "committed")]
    assert revocation_finished.is_set()
    assert not store.is_active_credential_for_client("client-a", "cred-a")


def test_commit_lease_does_not_run_action_after_revocation(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred-a",
        secret_digest=digest("secret-a"),
    )
    store.revoke_credential("cred-a")
    invoked = False

    def action() -> str:
        nonlocal invoked
        invoked = True
        return "must-not-run"

    active, result = store.run_if_identity_active("client-a", "cred-a", action)

    assert active is False
    assert result is None
    assert invoked is False
