"""Approval-bound orchestration for one configured, bounded process invocation.

This service is internal and is not registered with MCP until the native runner,
trusted approval flow, and Windows integration tests are accepted together.
"""
from __future__ import annotations

import json
import sys
import threading
import time
import unicodedata
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Callable

from devbridge.approval_service import ApprovalContext, ApprovalService
from devbridge.config import ProcessToolSetting
from devbridge.approvals import (
    ApprovalConflict,
    ApprovalRecord,
    ApprovalState,
    ApprovalStore,
    fingerprint_arguments,
)
from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import LocalIdentityProvider, RequestContext
from devbridge.process_tools import ProcessToolRegistry
from devbridge.windows_approval_ipc import ApprovalPresentation
from devbridge.windows_process_cwd_spike import WindowsWorkingDirectoryPin
from devbridge.windows_process_launch_spike import _PinnedExecutable
from devbridge.windows_process_stdio_spike import (
    BoundedProcessIOResult,
    run_bounded_output_process_spike,
)
from devbridge.workspaces import WorkspaceRegistry

MAX_APPROVED_PROCESS_RUNS = 128
MAX_PROCESS_ARGUMENTS = 64
MAX_PROCESS_ARGUMENT_BYTES = 16 * 1024
PROCESS_POLICY_VERSION = 1


class ProcessApplicationError(RuntimeError):
    """An approved process request failed before or during its one allowed execution."""


@dataclass(frozen=True, slots=True)
class ProcessResourceIdentity:
    executable_identity: str
    executable_sha256: str
    working_directory_identity: tuple[str, ...]
    working_directory_absolute_path: str

    def __post_init__(self) -> None:
        def valid_identity(value: str) -> bool:
            try:
                volume, file_id = value.split(":", 1)
                return (
                    len(volume) == 16
                    and len(file_id) == 32
                    and int(volume, 16) >= 0
                    and int(file_id, 16) >= 0
                )
            except (AttributeError, ValueError):
                return False

        if not isinstance(self.executable_identity, str) or not valid_identity(self.executable_identity):
            raise ValueError("Executable file identity is invalid.")
        if (
            not isinstance(self.executable_sha256, str)
            or len(self.executable_sha256) != 64
            or any(char not in "0123456789abcdef" for char in self.executable_sha256)
        ):
            raise ValueError("Executable SHA-256 is invalid.")
        if (
            not isinstance(self.working_directory_identity, tuple)
            or not self.working_directory_identity
            or any(not isinstance(item, str) or not valid_identity(item) for item in self.working_directory_identity)
        ):
            raise ValueError("Working-directory HANDLE identity chain is invalid.")
        if not isinstance(self.working_directory_absolute_path, str):
            raise ValueError("Working-directory absolute path is invalid.")
        path = PureWindowsPath(self.working_directory_absolute_path)
        if (
            len(self.working_directory_absolute_path) > 2048
            or not path.is_absolute()
            or not path.drive
            or self.working_directory_absolute_path.startswith("\\\\")
            or any(
                unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"}
                for char in self.working_directory_absolute_path
            )
        ):
            raise ValueError("Working-directory absolute path is invalid.")


@dataclass(frozen=True, slots=True)
class ProcessApprovalResponse:
    request_id: str
    state: ApprovalState
    target: str
    effect: str
    preview: str
    impact: str
    expires_at: float


@dataclass(frozen=True, slots=True)
class ProcessRunResponse:
    request_id: str
    tool_id: str
    workspace: str
    working_directory: str
    working_directory_absolute_path: str
    process_id: int
    exit_code: int
    timed_out: bool
    output_limit_exceeded: bool
    stdout: str
    stderr: str
    executable_sha256: str


@dataclass(frozen=True, slots=True)
class _PreparedProcessRun:
    tool_setting: ProcessToolSetting
    tool_id: str
    executable: str
    arguments: tuple[str, ...]
    workspace: str
    workspace_root: str
    working_directory_relative_path: str
    resource_identity: ProcessResourceIdentity
    timeout_seconds: float
    max_output_bytes: int
    policy_version: str
    tool_registry_version: str
    approval_arguments: dict[str, object]
    resource_fingerprint: str
    client_id: str
    session_id: str
    expires_at: float


def inspect_windows_process_resources(
    executable_path: str,
    workspace_root: str,
    working_directory_relative_path: str,
) -> ProcessResourceIdentity:
    """Capture executable and cwd identities using the existing Windows HANDLE pins."""
    if sys.platform != "win32":
        raise OSError("Approval-bound process execution is currently Windows-only.")
    executable = _PinnedExecutable.open(executable_path)
    working_directory = None
    try:
        working_directory = WindowsWorkingDirectoryPin.open(
            workspace_root,
            working_directory_relative_path,
        )
        return ProcessResourceIdentity(
            executable_identity=executable.identity,
            executable_sha256=executable.sha256,
            working_directory_identity=working_directory.identity_chain,
            working_directory_absolute_path=working_directory.absolute_path,
        )
    finally:
        executable.close()
        if working_directory is not None:
            working_directory.close()


def _validate_arguments(arguments: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    if not isinstance(arguments, (tuple, list)) or len(arguments) > MAX_PROCESS_ARGUMENTS:
        raise DomainError(
            ErrorCode.INVALID_ARGUMENT,
            f"arguments must be an array containing at most {MAX_PROCESS_ARGUMENTS} strings.",
        )
    normalized: list[str] = []
    total = 0
    for item in arguments:
        if (
            not isinstance(item, str)
            or any(unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} for char in item)
        ):
            raise DomainError(
                ErrorCode.INVALID_ARGUMENT,
                "Each process argument must not contain control, format, or line-separator characters.",
            )
        try:
            total += len(item.encode("utf-8", errors="strict"))
        except UnicodeEncodeError as exc:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "Process arguments must be valid UTF-8.") from exc
        if total > MAX_PROCESS_ARGUMENT_BYTES:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "The process argument vector exceeds 16 KiB.")
        normalized.append(item)
    return tuple(normalized)


class ProcessApplicationService:
    """Coordinate exact preview -> trusted approval -> revalidation -> one bounded process run."""

    def __init__(
        self,
        *,
        identity_provider: LocalIdentityProvider,
        policy: WorkspacePolicy,
        registry: WorkspaceRegistry,
        tools: ProcessToolRegistry,
        approval_service: ApprovalService,
        approval_store: ApprovalStore,
        preflight: Callable[[str, str, str], ProcessResourceIdentity] = inspect_windows_process_resources,
        runner: Callable[..., BoundedProcessIOResult] = run_bounded_output_process_spike,
        clock=time.time,
    ) -> None:
        self._identity = identity_provider
        self._policy = policy
        self._registry = registry
        self._tools = tools
        self._approval_service = approval_service
        self._approval_store = approval_store
        self._preflight = preflight
        self._runner = runner
        self._clock = clock
        self._condition = threading.Condition()
        self._lock = self._condition
        self._approved: dict[str, _PreparedProcessRun] = {}
        self._approval_slots_in_flight = 0
        self._active_runs = 0
        self._closed = False
        self._close_complete = False

    def prepare_and_request_approval(
        self,
        *,
        request_context: RequestContext,
        workspace: str,
        tool_id: str,
        arguments: tuple[str, ...] | list[str],
        working_directory: str = "",
    ) -> ProcessApprovalResponse:
        self._require_open()
        self._identity.require_active(request_context)
        registered = self._registry.get(workspace)
        self._policy.authorize(
            request_context,
            registered.name,
            WorkspaceOperation.PROCESS_EXECUTE,
        )
        tool = self._tools.get(tool_id)
        normalized_arguments = _validate_arguments(arguments)
        if (
            not isinstance(working_directory, str)
            or len(working_directory) > 2048
            or "\x00" in working_directory
            or any(unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} for char in working_directory)
        ):
            raise DomainError(
                ErrorCode.INVALID_ARGUMENT,
                "working_directory must be a bounded workspace-relative string.",
            )

        try:
            resource_identity = self._preflight(
                tool.executable,
                str(registered.root),
                working_directory,
            )
            if not isinstance(resource_identity, ProcessResourceIdentity):
                raise ValueError("Process preflight returned an invalid identity result.")
        except (OSError, ValueError) as exc:
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The configured executable or workspace working directory could not be safely pinned.",
            ) from exc

        arguments_digest = fingerprint_arguments({"arguments": list(normalized_arguments)})
        binding: dict[str, object] = {
            "process_policy_version": PROCESS_POLICY_VERSION,
            "tool_id": tool.name,
            "executable": tool.executable,
            "executable_identity": resource_identity.executable_identity,
            "executable_sha256": resource_identity.executable_sha256,
            "arguments_sha256": arguments_digest,
            "argument_count": len(normalized_arguments),
            "workspace_root": str(registered.root),
            "working_directory": working_directory,
            "working_directory_absolute_path": resource_identity.working_directory_absolute_path,
            "working_directory_identity": list(resource_identity.working_directory_identity),
            "timeout_seconds": tool.timeout_seconds,
            "max_output_bytes": tool.max_output_bytes,
            "workspace_policy_version": self._policy.policy_version_for(request_context),
            "tool_registry_version": self._tools.version,
        }
        fingerprint = fingerprint_arguments(binding)
        context = ApprovalContext.from_local_request(
            self._identity,
            request_context,
            registered.name,
        )
        target = f"{registered.name}: {resource_identity.working_directory_absolute_path}"
        preview = self._format_preview(
            tool_id=tool.name,
            tool_description=tool.description,
            executable=tool.executable,
            executable_identity=resource_identity.executable_identity,
            executable_sha256=resource_identity.executable_sha256,
            arguments=normalized_arguments,
            workspace_root=str(registered.root),
            working_directory=resource_identity.working_directory_absolute_path,
            timeout_seconds=tool.timeout_seconds,
            max_output_bytes=tool.max_output_bytes,
        )
        presentation = ApprovalPresentation(
            target=target,
            effect=f"Run configured process tool: {tool.name}",
            preview=preview,
            impact=(
                "PRIVILEGE WARNING: The process runs with the same Windows account privileges as DevBridge. "
                "The selected Workspace working directory is NOT an operating-system sandbox. "
                "The process may read or modify files outside this Workspace and may access the network. "
                "Its stdout and stderr are returned to the requesting AI client. "
                "Review the executable and every argument. Do not put passwords, API keys, or tokens in arguments, "
                "and do not run tools that print secrets or private data."
            ),
        )

        with self._lock:
            if self._closed:
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Process application service is closed.")
            self._purge_expired_locked()
            if len(self._approved) + self._approval_slots_in_flight >= MAX_APPROVED_PROCESS_RUNS:
                raise DomainError(
                    ErrorCode.RESOURCE_LIMIT,
                    "Too many approved process requests are awaiting commit.",
                )
            self._approval_slots_in_flight += 1

        record: ApprovalRecord | None = None
        binding_valid = False
        try:
            record = self._approval_service.request(
                context=context,
                operation=WorkspaceOperation.PROCESS_EXECUTE.value,
                arguments=binding,
                resource_fingerprint=fingerprint,
                presentation=presentation,
            )
            if (
                record.client_id != context.client_id
                or record.session_id != context.session_id
                or record.workspace != registered.name
                or record.operation != WorkspaceOperation.PROCESS_EXECUTE.value
                or record.arguments != binding
                or record.resource_fingerprint != fingerprint
            ):
                raise ProcessApplicationError("Approval result does not match the server-owned process preview.")
            binding_valid = True
        except Exception:
            if record is not None and record.state is ApprovalState.APPROVED:
                try:
                    self._approval_store.invalidate_approved(
                        record.request_id,
                        client_id=context.client_id,
                        session_id=context.session_id,
                        workspace=registered.name,
                        reason="resource_changed",
                    )
                except ApprovalConflict:
                    pass
            raise
        finally:
            with self._lock:
                if (
                    self._closed
                    and binding_valid
                    and record is not None
                    and record.state is ApprovalState.APPROVED
                ):
                    try:
                        self._approval_store.invalidate_approved(
                            record.request_id,
                            client_id=context.client_id,
                            session_id=context.session_id,
                            workspace=registered.name,
                            reason="resource_changed",
                        )
                    except ApprovalConflict:
                        pass
                self._approval_slots_in_flight -= 1
                self._condition.notify_all()
                if (
                    not self._closed
                    and binding_valid
                    and record is not None
                    and record.state is ApprovalState.APPROVED
                ):
                    self._approved[record.request_id] = _PreparedProcessRun(
                        tool_setting=tool,
                        tool_id=tool.name,
                        executable=tool.executable,
                        arguments=normalized_arguments,
                        workspace=registered.name,
                        workspace_root=str(registered.root),
                        working_directory_relative_path=working_directory,
                        resource_identity=resource_identity,
                        timeout_seconds=tool.timeout_seconds,
                        max_output_bytes=tool.max_output_bytes,
                        policy_version=str(binding["workspace_policy_version"]),
                        tool_registry_version=self._tools.version,
                        approval_arguments=binding,
                        resource_fingerprint=fingerprint,
                        client_id=context.client_id,
                        session_id=context.session_id,
                        expires_at=record.expires_at,
                    )

        assert record is not None
        with self._lock:
            if self._closed:
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Process application service closed during approval.")
        return ProcessApprovalResponse(
            request_id=record.request_id,
            state=record.state,
            target=target,
            effect=presentation.effect,
            preview=preview,
            impact=presentation.impact,
            expires_at=record.expires_at,
        )

    def commit_approved(
        self,
        *,
        request_context: RequestContext,
        request_id: str,
    ) -> ProcessRunResponse:
        """Commit an approved process under the exact workspace-operation lease."""
        self._require_open()
        self._identity.require_active(request_context)
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid process approval request ID is required.")
        with self._lock:
            entry = self._approved.get(request_id)
            if (
                entry is None
                or entry.client_id != request_context.principal_id
                or entry.session_id != request_context.session_id
            ):
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "No approved process request is available for this requester.",
                )
            workspace = entry.workspace
        action = lambda: self._commit_approved_under_identity_lease(
            request_context=request_context,
            request_id=request_id,
        )
        if request_context.transport.value == "authenticated_client":
            lease = getattr(self._identity, "run_if_workspace_operation_active", None)
            if not callable(lease):
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "Authenticated process commit leases are unavailable.",
                )
            return lease(
                request_context,
                workspace,
                WorkspaceOperation.PROCESS_EXECUTE.value,
                action,
            )
        # Local process concurrency is bounded by this service; do not hold the
        # identity lock for the lifetime of an external process.
        return action()

    def _commit_approved_under_identity_lease(
        self,
        *,
        request_context: RequestContext,
        request_id: str,
    ) -> ProcessRunResponse:
        self._require_open()
        self._identity.require_active(request_context)
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid process approval request ID is required.")

        with self._lock:
            if self._closed:
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Process application service is closed.")
            entry = self._approved.get(request_id)
            if entry is None:
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "No approved process request is available for this request.",
                )
            if (
                entry.client_id != request_context.principal_id
                or entry.session_id != request_context.session_id
            ):
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "The approved process request belongs to a different requester context.",
                )
            if self._clock() >= entry.expires_at:
                del self._approved[request_id]
                try:
                    self._approval_store.get_request(request_id)
                except ApprovalConflict:
                    pass
                raise DomainError(ErrorCode.APPROVAL_INVALID, "The process approval has expired.")
            if self._active_runs >= 1:
                raise DomainError(ErrorCode.RESOURCE_LIMIT, "Only one process may run at a time in this server.")
            del self._approved[request_id]
            self._active_runs += 1

        try:
            try:
                registered = self._registry.get(entry.workspace)
            except DomainError:
                self._invalidate(entry, request_id, "workspace_changed")
            if str(registered.root) != entry.workspace_root:
                self._invalidate(entry, request_id, "workspace_changed")
            try:
                self._policy.authorize(
                    request_context,
                    registered.name,
                    WorkspaceOperation.PROCESS_EXECUTE,
                )
            except DomainError:
                self._invalidate(entry, request_id, "authorization_denied")
            if self._policy.policy_version_for(request_context) != entry.policy_version:
                self._invalidate(entry, request_id, "policy_changed")
            if self._tools.version != entry.tool_registry_version:
                self._invalidate(entry, request_id, "resource_changed")
            try:
                tool = self._tools.get(entry.tool_id)
            except DomainError:
                self._invalidate(entry, request_id, "resource_changed")
            if tool != entry.tool_setting:
                self._invalidate(entry, request_id, "resource_changed")

            try:
                current_identity = self._preflight(
                    entry.executable,
                    entry.workspace_root,
                    entry.working_directory_relative_path,
                )
            except (OSError, ValueError):
                self._invalidate(entry, request_id, "resource_changed")
            if current_identity != entry.resource_identity:
                self._invalidate(entry, request_id, "resource_changed")

            try:
                consumed = self._approval_store.consume(
                    request_id,
                    client_id=entry.client_id,
                    session_id=entry.session_id,
                    workspace=entry.workspace,
                    operation=WorkspaceOperation.PROCESS_EXECUTE.value,
                    arguments=entry.approval_arguments,
                    resource_fingerprint=entry.resource_fingerprint,
                )
            except ApprovalConflict as exc:
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "Process approval is missing, expired, already used, or no longer matches.",
                ) from exc
            if consumed.state is not ApprovalState.CONSUMED:
                raise DomainError(ErrorCode.APPROVAL_INVALID, "Process approval was not consumed.")

            started_at = time.monotonic()
            arguments_digest = fingerprint_arguments({"arguments": list(entry.arguments)})
            try:
                result = self._runner(
                    entry.executable,
                    entry.arguments,
                    timeout_seconds=entry.timeout_seconds,
                    max_output_bytes=entry.max_output_bytes,
                    workspace_root=entry.workspace_root,
                    working_directory_relative_path=entry.working_directory_relative_path,
                    expected_working_directory_identity=entry.resource_identity.working_directory_identity,
                    expected_working_directory_absolute_path=entry.resource_identity.working_directory_absolute_path,
                    expected_executable_identity=entry.resource_identity.executable_identity,
                    expected_executable_sha256=entry.resource_identity.executable_sha256,
                )
            except Exception as exc:
                try:
                    self._approval_store.record_process_outcome(
                        request_id,
                        event="process_failed",
                        tool_id=entry.tool_id,
                        executable_sha256=entry.resource_identity.executable_sha256,
                        arguments_sha256=arguments_digest,
                        process_id=None,
                        exit_code=None,
                        timed_out=False,
                        output_limit_exceeded=False,
                        duration_ms=min(120_000, int((time.monotonic() - started_at) * 1000)),
                        failure_type=type(exc).__name__,
                    )
                except Exception as audit_exc:
                    raise ProcessApplicationError(
                        "Process execution failed and its failure audit could not be persisted."
                    ) from audit_exc
                raise ProcessApplicationError("The approved process could not be completed.") from exc

            try:
                self._approval_store.record_process_outcome(
                    request_id,
                    event="process_completed",
                    tool_id=entry.tool_id,
                    executable_sha256=result.executable_sha256,
                    arguments_sha256=arguments_digest,
                    process_id=result.process_id,
                    exit_code=result.exit_code,
                    timed_out=result.timed_out,
                    output_limit_exceeded=result.output_limit_exceeded,
                    duration_ms=min(120_000, int((time.monotonic() - started_at) * 1000)),
                )
            except Exception as exc:
                raise ProcessApplicationError(
                    "The process completed, but its audit record could not be persisted; output is withheld."
                ) from exc

            return ProcessRunResponse(
                request_id=request_id,
                tool_id=entry.tool_id,
                workspace=entry.workspace,
                working_directory=entry.working_directory_relative_path,
                working_directory_absolute_path=result.working_directory,
                process_id=result.process_id,
                exit_code=result.exit_code,
                timed_out=result.timed_out,
                output_limit_exceeded=result.output_limit_exceeded,
                stdout=result.stdout.decode("utf-8", errors="replace"),
                stderr=result.stderr.decode("utf-8", errors="replace"),
                executable_sha256=result.executable_sha256,
            )
        finally:
            with self._lock:
                self._active_runs -= 1
                self._condition.notify_all()

    def _invalidate(self, entry: _PreparedProcessRun, request_id: str, reason: str) -> None:
        try:
            self._approval_store.invalidate_approved(
                request_id,
                client_id=entry.client_id,
                session_id=entry.session_id,
                workspace=entry.workspace,
                reason=reason,
            )
        except ApprovalConflict:
            pass
        raise DomainError(
            ErrorCode.APPROVAL_INVALID,
            "Process approval is no longer valid; prepare a new request and obtain approval again.",
        )

    @staticmethod
    def _format_preview(
        *,
        tool_id: str,
        tool_description: str,
        executable: str,
        executable_identity: str,
        executable_sha256: str,
        arguments: tuple[str, ...],
        workspace_root: str,
        working_directory: str,
        timeout_seconds: float,
        max_output_bytes: int,
    ) -> str:
        rendered_arguments = json.dumps(list(arguments), ensure_ascii=False, indent=2)
        return (
            f"Tool: {tool_id} ({tool_description})\n"
            f"Executable: {executable}\n"
            f"Executable file identity: {executable_identity}\n"
            f"Executable SHA-256: {executable_sha256}\n"
            f"Workspace root: {workspace_root}\n"
            f"Working directory: {working_directory}\n"
            f"Arguments (exact array):\n{rendered_arguments}\n"
            f"Timeout: {timeout_seconds:g} seconds\n"
            f"Combined stdout/stderr limit: {max_output_bytes} bytes\n"
            "stdin: closed immediately (child receives EOF)\n"
            "Shell interpolation: not used by DevBridge"
        )

    def _purge_expired_locked(self) -> None:
        now = self._clock()
        expired = [key for key, value in self._approved.items() if now >= value.expires_at]
        for key in expired:
            del self._approved[key]
            try:
                self._approval_store.get_request(key)
            except ApprovalConflict:
                pass

    def _require_open(self) -> None:
        with self._lock:
            if self._closed:
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Process application service is closed.")

    def close(self) -> None:
        with self._condition:
            if self._closed:
                while not self._close_complete:
                    self._condition.wait()
                return
            self._closed = True
            outstanding = tuple(self._approved.items())
            self._approved.clear()
            while self._active_runs or self._approval_slots_in_flight:
                self._condition.wait()
        try:
            for request_id, entry in outstanding:
                try:
                    self._approval_store.invalidate_approved(
                        request_id,
                        client_id=entry.client_id,
                        session_id=entry.session_id,
                        workspace=entry.workspace,
                        reason="resource_changed",
                    )
                except ApprovalConflict:
                    pass
        finally:
            with self._condition:
                self._close_complete = True
                self._condition.notify_all()
