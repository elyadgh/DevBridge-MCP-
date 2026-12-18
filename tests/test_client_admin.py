from pathlib import Path

import pytest

from devbridge import client_admin
from devbridge.approvals import ApprovalStore
from devbridge.client_registry import ClientRegistryStore
from devbridge.credentials import parse_bearer_credential


def test_local_admin_create_prints_usable_one_time_token_and_persists_only_digest(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    store = ClientRegistryStore(tmp_path / "clients.sqlite3")
    monkeypatch.setattr(client_admin, "_open_store", lambda: store)

    client_admin.main(["client", "create", "--label", "CI operator"])
    output = capsys.readouterr().out
    lines = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    token = lines["Bearer credential (shown once)"]
    parsed = parse_bearer_credential(token)

    assert lines["Client ID"].startswith("client_")
    assert "HTTP gateway accepts this credential" in output
    assert store.get_client(lines["Client ID"]).display_label == "CI operator"
    credential = store.get_credential(parsed.credential_id)
    assert credential.secret_digest == parsed.secret_digest
    assert token not in (tmp_path / "clients.sqlite3").read_bytes().decode("latin-1")


def test_local_admin_rotate_revokes_old_credential_and_prints_new_one(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    store = ClientRegistryStore(tmp_path / "clients.sqlite3")
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred_abcdefghijklmnop",
        secret_digest="a" * 64,
    )
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    monkeypatch.setattr(client_admin, "_open_store", lambda: store)
    monkeypatch.setattr(client_admin, "_open_approval_store", lambda: approvals)

    client_admin.main(["client", "rotate", "client-a"])
    output = capsys.readouterr().out
    token = next(
        line.split(": ", 1)[1]
        for line in output.splitlines()
        if line.startswith("Bearer credential")
    )
    parsed = parse_bearer_credential(token)

    assert store.get_credential("cred_abcdefghijklmnop").revoked_at is not None
    assert store.get_credential(parsed.credential_id).secret_digest == parsed.secret_digest


def test_local_admin_revoke_and_disable_actions(tmp_path: Path, monkeypatch, capsys) -> None:
    store = ClientRegistryStore(tmp_path / "clients.sqlite3")
    store.create_client("client-a")
    store.add_credential(
        client_id="client-a",
        credential_id="cred_abcdefghijklmnop",
        secret_digest="b" * 64,
    )
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    monkeypatch.setattr(client_admin, "_open_store", lambda: store)
    monkeypatch.setattr(client_admin, "_open_approval_store", lambda: approvals)

    client_admin.main(["client", "revoke", "cred_abcdefghijklmnop"])
    client_admin.main(["client", "disable", "client-a"])

    assert store.get_credential("cred_abcdefghijklmnop").revoked_at is not None
    assert store.get_client("client-a").status.value == "disabled"
    assert "Client disabled" in capsys.readouterr().out


def test_local_admin_fails_closed_off_windows(monkeypatch) -> None:
    monkeypatch.setattr(client_admin.sys, "platform", "linux")

    with pytest.raises(RuntimeError, match="Windows local runtime"):
        client_admin._open_store()


def test_local_admin_grant_replaces_one_workspace_permissions_set(tmp_path: Path, monkeypatch, capsys) -> None:
    store = ClientRegistryStore(tmp_path / "clients.sqlite3")
    store.create_client("client-a")
    store.set_workspace_grants("client-a", {"project": ["file.read"]})
    monkeypatch.setattr(client_admin, "_open_store", lambda: store)

    client_admin.main([
        "client", "grant", "client-a",
        "--workspace", "project",
        "--operations", "directory.list",
    ])
    output = capsys.readouterr().out
    grants = store.get_workspace_grants("client-a")

    assert len(grants) == 1
    assert set(grants[0].operations) == {"directory.list"}
    assert "Workspace grant updated: project" in output
