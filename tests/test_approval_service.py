from __future__ import annotations

import pytest

import devbridge.approval_service as approval_service
from devbridge.approval_service import ApprovalContext, ApprovalService
from devbridge.approvals import ApprovalState, ApprovalStore
from devbridge.windows_approval_ipc import ApprovalPresentation


def presentation() -> ApprovalPresentation:
    return ApprovalPresentation(
        target="src/example.py",
        effect="Creates one new text file.",
        preview="--- /dev/null\n+++ src/example.py\n+print('hello')",
        impact="Creates one new file; no existing file is overwritten.",
    )


def test_service_binds_server_context_and_records_trusted_decision(tmp_path, monkeypatch) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    context = ApprovalContext(
        client_id="chatgpt-local",
        session_id="session-1",
        workspace="project",
    )
    observed: dict[str, object] = {}

    def approve_adapter(
        actual_store: ApprovalStore,
        record,
        shown: ApprovalPresentation,
    ):
        observed["record"] = record
        observed["presentation"] = shown
        return actual_store.decide(record.request_id, approved=True)

    monkeypatch.setattr(approval_service, "request_trusted_approval", approve_adapter)
    service = ApprovalService(store)
    result = service.request(
        context=context,
        operation="create_text_file",
        arguments={"path": "src/example.py", "content": "print('hello')"},
        resource_fingerprint="missing",
        presentation=presentation(),
    )

    assert result.state is ApprovalState.APPROVED
    assert result.client_id == "chatgpt-local"
    assert result.session_id == "session-1"
    assert result.workspace == "project"
    assert result.operation == "create_text_file"
    assert result.arguments["path"] == "src/example.py"
    assert observed["presentation"] == presentation()


def test_service_rejects_request_when_decision_adapter_fails(tmp_path, monkeypatch) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")

    request_ids: list[str] = []

    def broken_adapter(_store: ApprovalStore, record, _shown: ApprovalPresentation):
        request_ids.append(record.request_id)
        raise RuntimeError("UI launch failed")

    monkeypatch.setattr(approval_service, "request_trusted_approval", broken_adapter)
    service = ApprovalService(store)
    with pytest.raises(RuntimeError, match="UI launch failed"):
        service.request(
            context=ApprovalContext("local", "session", "project"),
            operation="create_text_file",
            arguments={"path": "new.txt"},
            resource_fingerprint="missing",
            presentation=presentation(),
        )

    # The request was persisted for audit, but the adapter failure made it terminal.
    assert len(request_ids) == 1
    rejected = store.get_request(request_ids[0])
    assert rejected.state is ApprovalState.REJECTED
    audit = store.audit_events(request_ids[0])
    assert audit[-1]["state"] == ApprovalState.REJECTED.value


def test_context_rejects_empty_or_control_character_identity() -> None:
    with pytest.raises(ValueError, match="client_id"):
        ApprovalContext("", "session", "workspace")
    with pytest.raises(ValueError, match="session_id"):
        ApprovalContext("client", "bad\nsession", "workspace")


def test_service_rejects_non_server_context(tmp_path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    service = ApprovalService(store)
    with pytest.raises(TypeError, match="server-created"):
        service.request(
            context={"client_id": "model-controlled"},  # type: ignore[arg-type]
            operation="create_text_file",
            arguments={"path": "new.txt"},
            resource_fingerprint="missing",
            presentation=presentation(),
        )
