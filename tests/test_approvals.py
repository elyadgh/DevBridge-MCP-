from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3

import pytest

from devbridge.approvals import (
    ApprovalConflict,
    ApprovalState,
    ApprovalStore,
    ApprovalStoreError,
)


class Clock:
    def __init__(self) -> None:
        self.value = 1_800_000_000.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def create_pending(store: ApprovalStore):
    return store.create_request(
        client_id="client-a",
        session_id="session-a",
        workspace="project",
        operation="write_file",
        arguments={"path": "notes.txt", "content": "hello"},
        resource_fingerprint="sha256:before",
    )


def approve(store: ApprovalStore, request_id: str) -> None:
    store.decide(request_id, approved=True)


def consume(store: ApprovalStore, request_id: str, **overrides):
    binding = {
        "client_id": "client-a",
        "session_id": "session-a",
        "workspace": "project",
        "operation": "write_file",
        "arguments": {"path": "notes.txt", "content": "hello"},
        "resource_fingerprint": "sha256:before",
    }
    binding.update(overrides)
    return store.consume(request_id, **binding)


def test_creates_pending_request_and_audit_without_argument_contents(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "state" / "approvals.sqlite3")
    record = create_pending(store)

    assert record.state is ApprovalState.PENDING
    assert len(record.request_id) >= 40
    assert record.expires_at - record.created_at == 120
    events = store.audit_events(record.request_id)
    assert [event["event"] for event in events] == ["created"]
    assert "hello" not in repr(events)
    assert "notes.txt" not in repr(events)


def test_canonical_argument_order_does_not_change_binding(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    record = store.create_request(
        client_id="client-a",
        session_id="session-a",
        workspace="project",
        operation="write_file",
        arguments={"content": "hello", "path": "notes.txt"},
        resource_fingerprint="sha256:before",
    )
    approve(store, record.request_id)
    result = consume(
        store,
        record.request_id,
        arguments={"path": "notes.txt", "content": "hello"},
    )
    assert result.state is ApprovalState.CONSUMED


@pytest.mark.parametrize(
    "override",
    [
        {"client_id": "client-b"},
        {"session_id": "session-b"},
        {"workspace": "other"},
        {"operation": "delete_file"},
        {"arguments": {"path": "notes.txt", "content": "changed"}},
        {"resource_fingerprint": "sha256:after"},
    ],
)
def test_binding_mismatch_invalidates_approved_request(
    tmp_path: Path, override: dict[str, object]
) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    record = create_pending(store)
    approve(store, record.request_id)

    with pytest.raises(ApprovalConflict, match="binding changed"):
        consume(store, record.request_id, **override)

    assert store.get_request(record.request_id).state is ApprovalState.INVALIDATED


def test_expired_pending_request_cannot_be_approved(tmp_path: Path) -> None:
    clock = Clock()
    store = ApprovalStore(tmp_path / "approvals.sqlite3", clock=clock)
    record = create_pending(store)
    clock.advance(121)

    with pytest.raises(ApprovalConflict, match="expired"):
        approve(store, record.request_id)

    assert store.get_request(record.request_id).state is ApprovalState.EXPIRED


def test_approved_request_expires_before_consumption(tmp_path: Path) -> None:
    clock = Clock()
    store = ApprovalStore(tmp_path / "approvals.sqlite3", clock=clock)
    record = create_pending(store)
    approve(store, record.request_id)
    clock.advance(121)

    with pytest.raises(ApprovalConflict, match="expired"):
        consume(store, record.request_id)

    assert store.get_request(record.request_id).state is ApprovalState.EXPIRED


def test_rejected_request_cannot_be_consumed(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    record = create_pending(store)
    store.decide(record.request_id, approved=False)

    with pytest.raises(ApprovalConflict):
        consume(store, record.request_id)

    assert store.get_request(record.request_id).state is ApprovalState.REJECTED


def test_consumed_request_cannot_be_replayed(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    record = create_pending(store)
    approve(store, record.request_id)
    assert consume(store, record.request_id).state is ApprovalState.CONSUMED

    with pytest.raises(ApprovalConflict):
        consume(store, record.request_id)


def test_two_consumers_cannot_use_the_same_approval(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    record = create_pending(store)
    approve(store, record.request_id)

    def attempt() -> str:
        try:
            consume(store, record.request_id)
            return "consumed"
        except ApprovalConflict:
            return "rejected"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))

    assert sorted(results) == ["consumed", "rejected"]
    assert store.get_request(record.request_id).state is ApprovalState.CONSUMED


def test_restart_expires_pending_and_approved_requests(tmp_path: Path) -> None:
    database = tmp_path / "approvals.sqlite3"
    store = ApprovalStore(database)
    pending = create_pending(store)
    approved = create_pending(store)
    approve(store, approved.request_id)

    restarted = ApprovalStore(database)
    assert restarted.get_request(pending.request_id).state is ApprovalState.EXPIRED
    assert restarted.get_request(approved.request_id).state is ApprovalState.EXPIRED


def test_corrupt_database_fails_closed(tmp_path: Path) -> None:
    database = tmp_path / "approvals.sqlite3"
    database.write_bytes(b"not a sqlite database")

    with pytest.raises(ApprovalStoreError):
        ApprovalStore(database)


@pytest.mark.parametrize("ttl", [0, -1, 601, True])
def test_rejects_invalid_ttl(tmp_path: Path, ttl: int) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    with pytest.raises(ValueError):
        store.create_request(
            client_id="client-a",
            session_id="session-a",
            workspace="project",
            operation="write_file",
            arguments={},
            resource_fingerprint="sha256:before",
            ttl_seconds=ttl,
        )


def test_rejects_non_json_and_oversized_arguments(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    with pytest.raises(ValueError):
        store.create_request(
            client_id="client-a",
            session_id="session-a",
            workspace="project",
            operation="write_file",
            arguments={"bad": object()},
            resource_fingerprint="sha256:before",
        )
    with pytest.raises(ValueError):
        store.create_request(
            client_id="client-a",
            session_id="session-a",
            workspace="project",
            operation="write_file",
            arguments={"content": "x" * (64 * 1024)},
            resource_fingerprint="sha256:before",
        )


def test_process_outcome_audit_is_redacted_and_requires_consumed_process_approval(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    arguments = {
        "tool_id": "pytest",
        "arguments": ["-m", "tests", "--password=never-store-this"],
    }
    record = store.create_request(
        client_id="client-a",
        session_id="session-a",
        workspace="project",
        operation="process.execute",
        arguments=arguments,
        resource_fingerprint="sha256:process-binding",
    )
    with pytest.raises(ApprovalConflict):
        store.record_process_outcome(
            record.request_id,
            event="process_completed",
            tool_id="pytest",
            executable_sha256="a" * 64,
            arguments_sha256="b" * 64,
            process_id=1234,
            exit_code=0,
            timed_out=False,
            output_limit_exceeded=False,
            duration_ms=250,
        )

    approve(store, record.request_id)
    consumed = store.consume(
        record.request_id,
        client_id="client-a",
        session_id="session-a",
        workspace="project",
        operation="process.execute",
        arguments=arguments,
        resource_fingerprint="sha256:process-binding",
    )
    assert consumed.state is ApprovalState.CONSUMED

    store.record_process_outcome(
        record.request_id,
        event="process_completed",
        tool_id="pytest",
        executable_sha256="a" * 64,
        arguments_sha256="b" * 64,
        process_id=1234,
        exit_code=0,
        timed_out=False,
        output_limit_exceeded=False,
        duration_ms=250,
    )
    events = store.audit_events(record.request_id)
    outcome = next(item for item in events if item["event"] == "process_completed")
    detail = json.loads(outcome["detail"])
    assert detail == {
        "tool_id": "pytest",
        "executable_sha256": "a" * 64,
        "arguments_sha256": "b" * 64,
        "process_id": 1234,
        "exit_code": 0,
        "timed_out": False,
        "output_limit_exceeded": False,
        "duration_ms": 250,
        "failure_type": None,
    }
    assert "never-store-this" not in outcome["detail"]
    assert store.get_request(record.request_id).state is ApprovalState.CONSUMED


def test_process_outcome_audit_rejects_invalid_digest_and_event(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    with pytest.raises(ValueError, match="Invalid process outcome event"):
        store.record_process_outcome(
            "missing",
            event="other",
            tool_id="pytest",
            executable_sha256="a" * 64,
            arguments_sha256="b" * 64,
            process_id=1,
            exit_code=0,
            timed_out=False,
            output_limit_exceeded=False,
            duration_ms=1,
        )


def test_client_revocation_invalidates_pending_and_approved_only(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    pending = create_pending(store)
    approved = create_pending(store)
    approve(store, approved.request_id)
    other = store.create_request(
        client_id="client-b",
        session_id="session-b",
        workspace="project",
        operation="write_file",
        arguments={"path": "other.txt"},
        resource_fingerprint="sha256:other",
    )
    approve(store, other.request_id)
    rejected = create_pending(store)
    store.decide(rejected.request_id, approved=False)

    count = store.invalidate_client_approvals("client-a", reason="credential_revoked")

    assert count == 2
    assert store.get_request(pending.request_id).state is ApprovalState.INVALIDATED
    assert store.get_request(approved.request_id).state is ApprovalState.INVALIDATED
    assert store.get_request(rejected.request_id).state is ApprovalState.REJECTED
    assert store.get_request(other.request_id).state is ApprovalState.APPROVED
    for request in (pending, approved):
        events = store.audit_events(request.request_id)
        assert events[-1]["event"] == "client_revocation"
        assert events[-1]["detail"] == "credential_revoked"


def test_admin_open_mode_preserves_other_clients_outstanding_approvals(tmp_path: Path) -> None:
    path = tmp_path / "approvals.sqlite3"
    first = ApprovalStore(path)
    request = create_pending(first)
    first.decide(request.request_id, approved=True)

    second = ApprovalStore(path, invalidate_stale_on_open=False)

    assert second.get_request(request.request_id).state is ApprovalState.APPROVED


def test_invalid_client_approval_invalidation_reason_is_rejected(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    with pytest.raises(ValueError, match="Invalid client-approval invalidation reason"):
        store.invalidate_client_approvals("client-a", reason="arbitrary")


def test_invalidated_pending_request_cannot_receive_late_ui_approval(tmp_path: Path) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    request = create_pending(store)

    assert store.invalidate_client_approvals(
        "client-a",
        reason="credential_revoked",
    ) == 1
    with pytest.raises(ApprovalConflict, match="Only a pending approval"):
        store.decide(request.request_id, approved=True)
    assert store.get_request(request.request_id).state is ApprovalState.INVALIDATED
