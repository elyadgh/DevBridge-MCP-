from pathlib import Path

import pytest

from devbridge.approvals import ApprovalState, ApprovalStore, ApprovalStoreError
from devbridge.client_authentication import ClientAuthenticationService
from devbridge.client_lifecycle import ClientLifecycleService
from devbridge.client_registry import ClientRegistryStore
from devbridge.client_sessions import ClientSessionProvider
from devbridge.credentials import issue_credential
from devbridge.errors import DomainError


def _request(store: ApprovalStore, client_id: str, session_id: str):
    return store.create_request(
        client_id=client_id,
        session_id=session_id,
        workspace="project",
        operation="file.create",
        arguments={"path": "src/new.py"},
        resource_fingerprint="sha256:before",
    )


def _build(tmp_path: Path):
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    issued = issue_credential()
    registry.provision_client(
        client_id="client-a",
        display_label="Client A",
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=None,
    )
    authentication = ClientAuthenticationService(registry)
    sessions = ClientSessionProvider(authentication)
    context = sessions.create_session(issued.bearer_token)
    lifecycle = ClientLifecycleService(registry, approvals, sessions)
    return registry, approvals, authentication, sessions, context, issued, lifecycle


def test_revocation_invalidates_sessions_and_all_client_approvals(tmp_path: Path) -> None:
    registry, approvals, authentication, sessions, context, issued, lifecycle = _build(tmp_path)
    pending = _request(approvals, "client-a", context.session_id)
    approved = _request(approvals, "client-a", context.session_id)
    approvals.decide(approved.request_id, approved=True)

    other_credential = issue_credential()
    registry.provision_client(
        client_id="client-b",
        display_label="Client B",
        credential_id=other_credential.credential_id,
        secret_digest=other_credential.secret_digest,
        expires_at=None,
    )
    other_context = sessions.create_session(other_credential.bearer_token)
    other = _request(approvals, "client-b", other_context.session_id)
    approvals.decide(other.request_id, approved=True)

    outcome = lifecycle.revoke_credential(issued.credential_id)

    assert outcome.approval_cleanup_complete is True
    assert outcome.approvals_invalidated == 2
    assert outcome.sessions_invalidated == 1
    assert sessions.active_session_count == 1
    sessions.require_active(other_context)
    assert approvals.get_request(pending.request_id).state is ApprovalState.INVALIDATED
    assert approvals.get_request(approved.request_id).state is ApprovalState.INVALIDATED
    assert approvals.get_request(other.request_id).state is ApprovalState.APPROVED
    assert authentication.is_identity_active("client-a", issued.credential_id) is False
    with pytest.raises(DomainError):
        sessions.require_active(context)


def test_rotation_invalidates_old_session_and_approvals(tmp_path: Path) -> None:
    registry, approvals, _authentication, sessions, context, old, lifecycle = _build(tmp_path)
    request = _request(approvals, "client-a", context.session_id)
    approvals.decide(request.request_id, approved=True)
    replacement = issue_credential()

    credential, outcome = lifecycle.rotate_credential(
        client_id="client-a",
        credential_id=replacement.credential_id,
        secret_digest=replacement.secret_digest,
    )

    assert credential.credential_id == replacement.credential_id
    assert outcome.approvals_invalidated == 1
    assert outcome.sessions_invalidated == 1
    assert approvals.get_request(request.request_id).state is ApprovalState.INVALIDATED
    assert sessions.active_session_count == 0
    with pytest.raises(DomainError):
        sessions.require_active(context)
    new_context = sessions.create_session(replacement.bearer_token)
    assert new_context.credential_id == replacement.credential_id
    assert registry.get_credential(old.credential_id).revoked_at is not None


def test_disabling_client_evicts_all_sessions_and_approvals(tmp_path: Path) -> None:
    registry, approvals, _authentication, sessions, context, issued, lifecycle = _build(tmp_path)
    request = _request(approvals, "client-a", context.session_id)

    outcome = lifecycle.disable_client("client-a")

    assert outcome.approval_cleanup_complete is True
    assert outcome.approvals_invalidated == 1
    assert outcome.sessions_invalidated == 1
    assert approvals.get_request(request.request_id).state is ApprovalState.INVALIDATED
    assert registry.get_client("client-a").status.value == "disabled"
    assert registry.get_credential(issued.credential_id).revoked_at is not None
    assert sessions.active_session_count == 0


def test_approval_store_cleanup_failure_keeps_revoked_identity_denied(
    tmp_path: Path, monkeypatch
) -> None:
    registry, approvals, authentication, sessions, context, issued, lifecycle = _build(tmp_path)

    def fail_cleanup(*_args, **_kwargs):
        raise ApprovalStoreError("simulated storage outage")

    monkeypatch.setattr(approvals, "invalidate_client_approvals", fail_cleanup)
    outcome = lifecycle.revoke_credential(issued.credential_id)

    assert outcome.approval_cleanup_complete is False
    assert outcome.sessions_invalidated == 1
    assert authentication.is_identity_active("client-a", issued.credential_id) is False
    with pytest.raises(DomainError):
        sessions.run_if_active(context, lambda: "must-not-run")
