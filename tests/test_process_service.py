from __future__ import annotations

import json

import pytest

from devbridge.approval_service import ApprovalService
from devbridge.approvals import ApprovalState, ApprovalStore, fingerprint_arguments
from devbridge.authorization import WorkspaceGrant, WorkspaceOperation, WorkspacePolicy
from devbridge.config import ProcessToolSetting
from devbridge.errors import DomainError
from devbridge.identity import LocalIdentityProvider
from devbridge.process_service import (
    ProcessApplicationService,
    ProcessResourceIdentity,
)
from devbridge.process_tools import ProcessToolRegistry
from devbridge.windows_process_stdio_spike import BoundedProcessIOResult
from devbridge.workspaces import Workspace, WorkspaceRegistry


EXECUTABLE_ID = "0000000000000001:00000000000000000000000000000001"
WORKSPACE_ID = "0000000000000001:00000000000000000000000000000002"
CHANGED_WORKSPACE_ID = "0000000000000001:00000000000000000000000000000003"
EXECUTABLE_SHA = "a" * 64


def resource_identity(working_id: str = WORKSPACE_ID) -> ProcessResourceIdentity:
    return ProcessResourceIdentity(
        executable_identity=EXECUTABLE_ID,
        executable_sha256=EXECUTABLE_SHA,
        working_directory_identity=(WORKSPACE_ID, working_id),
        working_directory_absolute_path="C:\\workspace\\src",
    )


def build_service(tmp_path, monkeypatch, *, approve=True, read_only=False, preflight=None, runner=None):
    workspace_root = tmp_path / "workspace"
    workspace_root.mkdir()
    identity = LocalIdentityProvider()
    registry = WorkspaceRegistry((Workspace("project", workspace_root),))
    if read_only:
        policy = WorkspacePolicy.read_only(identity, ("project",))
    else:
        policy = WorkspacePolicy(
            identity,
            (
                WorkspaceGrant(
                    principal_id=identity.context.principal_id,
                    workspace="project",
                    operations=frozenset(
                        {
                            WorkspaceOperation.DIRECTORY_LIST,
                            WorkspaceOperation.FILE_READ,
                            WorkspaceOperation.PROCESS_EXECUTE,
                        }
                    ),
                ),
            ),
            workspace_list_principals=(identity.context.principal_id,),
        )
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    presentations = []

    def trusted_ui(approval_store, record, presentation):
        presentations.append(presentation)
        return approval_store.decide(record.request_id, approved=approve)

    monkeypatch.setattr("devbridge.approval_service.request_trusted_approval", trusted_ui)
    tools = ProcessToolRegistry(
        (
            ProcessToolSetting(
                "pytest",
                "C:\\Python312\\python.exe",
                "Run approved test invocations",
                10.0,
                65536,
            ),
        )
    )
    preflight = preflight or (lambda _exe, _root, _cwd: resource_identity())
    calls = []

    def default_runner(executable, arguments, **kwargs):
        calls.append((executable, tuple(arguments), kwargs))
        return BoundedProcessIOResult(
            process_id=4242,
            exit_code=0,
            timed_out=False,
            output_limit_exceeded=False,
            stdout=b"tests passed\n",
            stderr=b"",
            executable_path=executable,
            executable_sha256=EXECUTABLE_SHA,
            executable_file_id=EXECUTABLE_ID,
            working_directory="C:\\workspace\\src",
            working_directory_identity=resource_identity().working_directory_identity,
        )

    service = ProcessApplicationService(
        identity_provider=identity,
        policy=policy,
        registry=registry,
        tools=tools,
        approval_service=ApprovalService(store),
        approval_store=store,
        preflight=preflight,
        runner=runner or default_runner,
    )
    return identity, workspace_root, store, tools, presentations, calls, service


def prepare(service, identity):
    return service.prepare_and_request_approval(
        request_context=identity.context,
        workspace="project",
        tool_id="pytest",
        arguments=("-m", "tests", "--maxfail=1"),
        working_directory="src",
    )


def test_process_service_requires_approval_binds_exact_command_and_consumes_once(tmp_path, monkeypatch):
    identity, _root, store, _tools, presentations, calls, service = build_service(tmp_path, monkeypatch)
    approval = prepare(service, identity)

    assert approval.state is ApprovalState.APPROVED
    assert "\nExecutable: " in approval.preview
    assert "\nArguments (exact array):\n[" in approval.preview
    assert "\nTimeout: " in approval.preview
    persisted = store.get_request(approval.request_id)
    expected_arguments_digest = fingerprint_arguments(
        {"arguments": ["-m", "tests", "--maxfail=1"]}
    )
    assert persisted.arguments["arguments_sha256"] == expected_arguments_digest
    assert persisted.arguments["argument_count"] == 3
    assert "arguments" not in persisted.arguments
    assert "--maxfail=1" not in json.dumps(persisted.arguments)
    assert approval.target == "project: C:\\workspace\\src"
    assert "Executable: C:\\Python312\\python.exe" in approval.preview
    assert f"Executable file identity: {EXECUTABLE_ID}" in approval.preview
    assert f"Executable SHA-256: {EXECUTABLE_SHA}" in approval.preview
    assert f"Workspace root: {_root}" in approval.preview
    assert "Working directory: C:\\workspace\\src" in approval.preview
    assert '"--maxfail=1"' in approval.preview
    assert "NOT an operating-system sandbox" in approval.impact
    assert "returned to the requesting AI client" in approval.impact
    assert calls == []

    result = service.commit_approved(
        request_context=identity.context,
        request_id=approval.request_id,
    )

    assert result.exit_code == 0
    assert result.stdout == "tests passed\n"
    assert len(calls) == 1
    executable, arguments, kwargs = calls[0]
    assert executable == "C:\\Python312\\python.exe"
    assert arguments == ("-m", "tests", "--maxfail=1")
    assert kwargs["expected_executable_identity"] == EXECUTABLE_ID
    assert kwargs["expected_executable_sha256"] == EXECUTABLE_SHA
    assert kwargs["expected_working_directory_identity"] == resource_identity().working_directory_identity
    assert kwargs["expected_working_directory_absolute_path"] == "C:\\workspace\\src"
    assert store.get_request(approval.request_id).state is ApprovalState.CONSUMED
    audit = store.audit_events(approval.request_id)
    outcome = next(item for item in audit if item["event"] == "process_completed")
    detail = json.loads(outcome["detail"])
    assert detail["tool_id"] == "pytest"
    assert detail["process_id"] == 4242
    assert "maxfail" not in outcome["detail"]

    with pytest.raises(DomainError):
        service.commit_approved(
            request_context=identity.context,
            request_id=approval.request_id,
        )


def test_read_only_workspace_denies_process_before_preflight_or_approval(tmp_path, monkeypatch):
    preflight_calls = []
    identity, _root, store, _tools, presentations, calls, service = build_service(
        tmp_path,
        monkeypatch,
        read_only=True,
        preflight=lambda *args: preflight_calls.append(args) or resource_identity(),
    )
    with pytest.raises(DomainError):
        prepare(service, identity)
    assert preflight_calls == []
    assert presentations == []
    assert calls == []
    assert store.audit_events("missing") == []


def test_rejected_process_approval_never_runs_or_creates_outcome_audit(tmp_path, monkeypatch):
    identity, _root, store, _tools, _presentations, calls, service = build_service(
        tmp_path,
        monkeypatch,
        approve=False,
    )
    approval = prepare(service, identity)
    assert approval.state is ApprovalState.REJECTED
    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)
    assert calls == []
    assert store.get_request(approval.request_id).state is ApprovalState.REJECTED
    assert not any(item["event"].startswith("process_") for item in store.audit_events(approval.request_id))


def test_changed_workspace_directory_identity_invalidates_approval_before_runner(tmp_path, monkeypatch):
    preflight_calls = 0

    def preflight(_exe, _root, _cwd):
        nonlocal preflight_calls
        preflight_calls += 1
        if preflight_calls == 1:
            return resource_identity()
        return resource_identity(CHANGED_WORKSPACE_ID)

    identity, _root, store, _tools, _presentations, calls, service = build_service(
        tmp_path,
        monkeypatch,
        preflight=preflight,
    )
    approval = prepare(service, identity)
    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)

    assert calls == []
    assert store.get_request(approval.request_id).state is ApprovalState.INVALIDATED


def test_changed_process_tool_registry_invalidates_approval(tmp_path, monkeypatch):
    identity, _root, store, tools, _presentations, calls, service = build_service(tmp_path, monkeypatch)
    approval = prepare(service, identity)
    service._tools = ProcessToolRegistry(
        (
            ProcessToolSetting(
                "pytest",
                "C:\\Python312\\python.exe",
                "Changed description",
                10.0,
                65536,
            ),
        )
    )

    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)
    assert calls == []
    assert store.get_request(approval.request_id).state is ApprovalState.INVALIDATED


def test_foreign_context_cannot_commit_an_approved_process(tmp_path, monkeypatch):
    identity, _root, _store, _tools, _presentations, calls, service = build_service(tmp_path, monkeypatch)
    approval = prepare(service, identity)
    foreign = LocalIdentityProvider()

    with pytest.raises(DomainError):
        service.commit_approved(request_context=foreign.context, request_id=approval.request_id)
    assert calls == []


def test_runner_failure_is_audited_and_approval_cannot_be_replayed(tmp_path, monkeypatch):
    def failing_runner(*_args, **_kwargs):
        raise OSError("private native error details")

    identity, _root, store, _tools, _presentations, calls, service = build_service(
        tmp_path,
        monkeypatch,
        runner=failing_runner,
    )
    approval = prepare(service, identity)

    with pytest.raises(RuntimeError, match="could not be completed"):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)

    assert store.get_request(approval.request_id).state is ApprovalState.CONSUMED
    events = store.audit_events(approval.request_id)
    failure = next(item for item in events if item["event"] == "process_failed")
    assert "private native error details" not in failure["detail"]
    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)


def test_service_close_invalidates_uncommitted_approved_process_requests(tmp_path, monkeypatch):
    identity, _root, store, _tools, _presentations, calls, service = build_service(tmp_path, monkeypatch)
    approval = prepare(service, identity)
    service.close()

    assert store.get_request(approval.request_id).state is ApprovalState.INVALIDATED
    assert calls == []
    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)


@pytest.mark.parametrize(
    "arguments",
    [
        ("bad\x00arg",),
        ("bad\x1barg",),
        ("bad\u202e.exe",),
        ("bad\u2028arg",),
        ("bad\u2029arg",),
        tuple(str(i) for i in range(65)),
        ("x" * 16385,),
    ],
)
def test_invalid_process_arguments_are_rejected_before_preflight(tmp_path, monkeypatch, arguments):
    preflight_calls = []
    identity, _root, _store, _tools, presentations, calls, service = build_service(
        tmp_path,
        monkeypatch,
        preflight=lambda *args: preflight_calls.append(args) or resource_identity(),
    )
    with pytest.raises(DomainError):
        service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            tool_id="pytest",
            arguments=arguments,
        )
    assert preflight_calls == []
    assert presentations == []
    assert calls == []


def test_changed_executable_hash_invalidates_approval_before_runner(tmp_path, monkeypatch):
    preflight_calls = 0

    def preflight(_exe, _root, _cwd):
        nonlocal preflight_calls
        preflight_calls += 1
        if preflight_calls == 1:
            return resource_identity()
        return ProcessResourceIdentity(
            executable_identity=EXECUTABLE_ID,
            executable_sha256="b" * 64,
            working_directory_identity=resource_identity().working_directory_identity,
            working_directory_absolute_path="C:\\workspace\\src",
        )

    identity, _root, store, _tools, _presentations, calls, service = build_service(
        tmp_path,
        monkeypatch,
        preflight=preflight,
    )
    approval = prepare(service, identity)

    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)

    assert calls == []
    assert store.get_request(approval.request_id).state is ApprovalState.INVALIDATED


def test_service_enforces_one_active_process_and_keeps_second_approval_usable(tmp_path, monkeypatch):
    import threading

    started = threading.Event()
    release = threading.Event()
    results = []

    def blocking_runner(executable, arguments, **kwargs):
        started.set()
        assert release.wait(timeout=5)
        return BoundedProcessIOResult(
            process_id=4242,
            exit_code=0,
            timed_out=False,
            output_limit_exceeded=False,
            stdout=b"done",
            stderr=b"",
            executable_path=executable,
            executable_sha256=EXECUTABLE_SHA,
            executable_file_id=EXECUTABLE_ID,
            working_directory="C:\\workspace\\src",
            working_directory_identity=resource_identity().working_directory_identity,
        )

    identity, _root, store, _tools, _presentations, _calls, service = build_service(
        tmp_path,
        monkeypatch,
        runner=blocking_runner,
    )
    first = prepare(service, identity)
    second = prepare(service, identity)

    def commit_first():
        try:
            results.append(
                service.commit_approved(
                    request_context=identity.context,
                    request_id=first.request_id,
                )
            )
        except BaseException as exc:
            results.append(exc)

    thread = threading.Thread(target=commit_first, daemon=True)
    thread.start()
    assert started.wait(timeout=5)

    with pytest.raises(DomainError):
        service.commit_approved(
            request_context=identity.context,
            request_id=second.request_id,
        )
    assert store.get_request(second.request_id).state is ApprovalState.APPROVED

    release.set()
    thread.join(timeout=8)
    assert not thread.is_alive()
    assert len(results) == 1
    assert not isinstance(results[0], BaseException)

    second_result = service.commit_approved(
        request_context=identity.context,
        request_id=second.request_id,
    )
    assert second_result.exit_code == 0
    assert store.get_request(first.request_id).state is ApprovalState.CONSUMED
    assert store.get_request(second.request_id).state is ApprovalState.CONSUMED


def test_changed_workspace_policy_version_invalidates_approval(tmp_path, monkeypatch):
    identity, _root, store, _tools, _presentations, calls, service = build_service(tmp_path, monkeypatch)
    approval = prepare(service, identity)
    service._policy = WorkspacePolicy(
        identity,
        (
            WorkspaceGrant(
                principal_id=identity.context.principal_id,
                workspace="project",
                operations=frozenset(
                    {
                        WorkspaceOperation.DIRECTORY_LIST,
                        WorkspaceOperation.FILE_READ,
                        WorkspaceOperation.FILE_CREATE,
                        WorkspaceOperation.PROCESS_EXECUTE,
                    }
                ),
            ),
        ),
        workspace_list_principals=(identity.context.principal_id,),
    )

    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)
    assert calls == []
    assert store.get_request(approval.request_id).state is ApprovalState.INVALIDATED


def test_changed_workspace_root_invalidates_approval(tmp_path, monkeypatch):
    identity, _root, store, _tools, _presentations, calls, service = build_service(tmp_path, monkeypatch)
    approval = prepare(service, identity)
    alternate_root = tmp_path / "alternate-workspace"
    alternate_root.mkdir()
    service._registry = WorkspaceRegistry((Workspace("project", alternate_root),))

    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)
    assert calls == []
    assert store.get_request(approval.request_id).state is ApprovalState.INVALIDATED


def test_expired_process_approval_is_marked_expired_in_store(tmp_path, monkeypatch):
    identity, _root, store, _tools, _presentations, calls, service = build_service(tmp_path, monkeypatch)
    approval = prepare(service, identity)
    future = approval.expires_at + 1
    service._clock = lambda: future
    store._clock = lambda: future

    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)

    assert store.get_request(approval.request_id).state is ApprovalState.EXPIRED
    assert calls == []


def test_process_working_directory_rejects_nul_before_preflight(tmp_path, monkeypatch):
    preflight_calls = []
    identity, _root, _store, _tools, _presentations, calls, service = build_service(
        tmp_path,
        monkeypatch,
        preflight=lambda *args: preflight_calls.append(args) or resource_identity(),
    )

    with pytest.raises(DomainError, match="working_directory"):
        service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            tool_id="pytest",
            arguments=("-m", "tests"),
            working_directory="src\x00child",
        )

    assert preflight_calls == []
    assert calls == []


def test_service_close_waits_for_active_process_before_returning(tmp_path, monkeypatch):
    import threading

    started = threading.Event()
    release = threading.Event()
    close_finished = threading.Event()
    results = []

    def blocking_runner(executable, arguments, **kwargs):
        started.set()
        assert release.wait(timeout=5)
        return BoundedProcessIOResult(
            process_id=4242,
            exit_code=0,
            timed_out=False,
            output_limit_exceeded=False,
            stdout=b"completed",
            stderr=b"",
            executable_path=executable,
            executable_sha256=EXECUTABLE_SHA,
            executable_file_id=EXECUTABLE_ID,
            working_directory="C:\\workspace\\src",
            working_directory_identity=resource_identity().working_directory_identity,
        )

    identity, _root, store, _tools, _presentations, _calls, service = build_service(
        tmp_path,
        monkeypatch,
        runner=blocking_runner,
    )
    approval = prepare(service, identity)

    def commit():
        try:
            results.append(
                service.commit_approved(
                    request_context=identity.context,
                    request_id=approval.request_id,
                )
            )
        except BaseException as exc:
            results.append(exc)

    run_thread = threading.Thread(target=commit, daemon=True)
    run_thread.start()
    assert started.wait(timeout=5)

    close_thread = threading.Thread(
        target=lambda: (service.close(), close_finished.set()),
        daemon=True,
    )
    close_thread.start()
    assert not close_finished.wait(timeout=0.1)

    release.set()
    run_thread.join(timeout=8)
    close_thread.join(timeout=8)

    assert not run_thread.is_alive()
    assert not close_thread.is_alive()
    assert close_finished.is_set()
    assert len(results) == 1
    assert not isinstance(results[0], BaseException)
    assert store.get_request(approval.request_id).state is ApprovalState.CONSUMED
    assert any(
        event["event"] == "process_completed"
        for event in store.audit_events(approval.request_id)
    )


def test_service_close_waits_for_inflight_approval_and_invalidates_it(tmp_path, monkeypatch):
    import threading

    approval_started = threading.Event()
    release_approval = threading.Event()
    close_finished = threading.Event()
    results = []
    request_ids = []

    def blocked_trusted_ui(approval_store, record, presentation):
        request_ids.append(record.request_id)
        approval_started.set()
        assert release_approval.wait(timeout=5)
        return approval_store.decide(record.request_id, approved=True)

    identity, _root, store, _tools, _presentations, _calls, service = build_service(
        tmp_path,
        monkeypatch,
    )
    monkeypatch.setattr(
        "devbridge.approval_service.request_trusted_approval",
        blocked_trusted_ui,
    )

    def prepare_in_background():
        try:
            results.append(prepare(service, identity))
        except BaseException as exc:
            results.append(exc)

    prepare_thread = threading.Thread(target=prepare_in_background, daemon=True)
    prepare_thread.start()
    assert approval_started.wait(timeout=5)

    close_thread = threading.Thread(
        target=lambda: (service.close(), close_finished.set()),
        daemon=True,
    )
    close_thread.start()
    assert not close_finished.wait(timeout=0.1)

    release_approval.set()
    prepare_thread.join(timeout=8)
    close_thread.join(timeout=8)

    assert not prepare_thread.is_alive()
    assert not close_thread.is_alive()
    assert close_finished.is_set()
    assert len(results) == 1
    assert isinstance(results[0], DomainError)
    assert len(request_ids) == 1
    assert store.get_request(request_ids[0]).state is ApprovalState.INVALIDATED


@pytest.mark.parametrize("separator", ["\u2028", "\u2029"])
def test_process_working_directory_rejects_unicode_line_separators_before_preflight(
    tmp_path,
    monkeypatch,
    separator,
):
    preflight_calls = []
    identity, _root, _store, _tools, _presentations, calls, service = build_service(
        tmp_path,
        monkeypatch,
        preflight=lambda *args: preflight_calls.append(args) or resource_identity(),
    )

    with pytest.raises(DomainError, match="working_directory"):
        service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            tool_id="pytest",
            arguments=("-m", "tests"),
            working_directory=f"src{separator}child",
        )

    assert preflight_calls == []
    assert calls == []


@pytest.mark.parametrize("separator", ["\u2028", "\u2029"])
def test_process_resource_identity_rejects_unicode_line_separators(separator):
    with pytest.raises(ValueError, match="Working-directory absolute path"):
        ProcessResourceIdentity(
            executable_identity=EXECUTABLE_ID,
            executable_sha256=EXECUTABLE_SHA,
            working_directory_identity=(WORKSPACE_ID,),
            working_directory_absolute_path=f"C:\\workspace\\src{separator}child",
        )


def test_policy_change_during_process_approval_invalidates_the_original_binding(tmp_path, monkeypatch):
    identity, _root, store, _tools, _presentations, calls, service = build_service(tmp_path, monkeypatch)
    original_request = service._approval_service.request

    def approve_then_change_policy(**kwargs):
        record = original_request(**kwargs)
        service._policy = WorkspacePolicy(
            identity,
            (
                WorkspaceGrant(
                    principal_id=identity.context.principal_id,
                    workspace="project",
                    operations=frozenset(
                        {
                            WorkspaceOperation.DIRECTORY_LIST,
                            WorkspaceOperation.FILE_READ,
                            WorkspaceOperation.FILE_CREATE,
                            WorkspaceOperation.PROCESS_EXECUTE,
                        }
                    ),
                ),
            ),
            workspace_list_principals=(identity.context.principal_id,),
        )
        return record

    monkeypatch.setattr(service._approval_service, "request", approve_then_change_policy)
    approval = prepare(service, identity)

    with pytest.raises(DomainError):
        service.commit_approved(request_context=identity.context, request_id=approval.request_id)

    assert calls == []
    assert store.get_request(approval.request_id).state is ApprovalState.INVALIDATED
