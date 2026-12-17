"""MCP server composition with opt-in, approval-gated file mutations."""
from __future__ import annotations

import logging
import sys
from dataclasses import dataclass

from mcp.server import MCPServer

from devbridge import __version__
from devbridge.approval_service import ApprovalService
from devbridge.approvals import ApprovalStore
from devbridge.authorization import WorkspaceGrant, WorkspaceOperation, WorkspacePolicy
from devbridge.commit_validation import CommitValidationService
from devbridge.config import ConfigurationError, Settings, load_settings
from devbridge.create_journal import CreateTransactionJournal
from devbridge.create_service import CreateApplicationError, CreateApplicationService
from devbridge.errors import DomainError
from devbridge.replace_journal import ReplaceTransactionJournal
from devbridge.replace_service import ReplaceApplicationError, ReplaceApplicationService
from devbridge.replace_recovery_service import (
    ReplaceRecoveryApplicationError,
    ReplaceRecoveryApplicationService,
)
from devbridge.process_service import ProcessApplicationError, ProcessApplicationService
from devbridge.process_tools import ProcessToolRegistry
from devbridge.file_preview import FilePreviewService
from devbridge.filesystem import ReadOnlyWorkspaceFiles
from devbridge.identity import LocalIdentityProvider
from devbridge.logging_config import configure_logging
from devbridge.resource_fingerprint import ResourceFingerprintService
from devbridge.text_file_service import WorkspaceTextReadService
from devbridge.windows_journalled_create import WindowsJournalledCreateAdapter
from devbridge.windows_journalled_replace import WindowsJournalledReplaceAdapter
from devbridge.windows_private_state import WindowsPrivateStateDirectory
from devbridge.workspaces import Workspace, WorkspaceRegistry

logger = logging.getLogger(__name__)
_SERVER_SUPPORTED_OPERATIONS = frozenset(
    {
        WorkspaceOperation.DIRECTORY_LIST,
        WorkspaceOperation.FILE_READ,
        WorkspaceOperation.FILE_CREATE,
        WorkspaceOperation.FILE_REPLACE,
        WorkspaceOperation.FILE_RECOVER,
        WorkspaceOperation.PROCESS_EXECUTE,
    }
)


@dataclass(slots=True)
class ServerRuntime:
    """Own the MCP server and every long-lived service/guard it depends on."""

    server: MCPServer
    create_service: CreateApplicationService | None = None
    replace_service: ReplaceApplicationService | None = None
    recovery_service: ReplaceRecoveryApplicationService | None = None
    process_service: ProcessApplicationService | None = None
    approval_store: ApprovalStore | None = None
    journal: CreateTransactionJournal | None = None
    replace_journal: ReplaceTransactionJournal | None = None
    _closed: bool = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for resource in (
            self.process_service,
            self.recovery_service,
            self.replace_service,
            self.create_service,
            self.approval_store,
            self.journal,
            self.replace_journal,
        ):
            if resource is None:
                continue
            try:
                resource.close()
            except Exception as exc:
                logger.error("DevBridge shutdown cleanup failed (%s).", type(exc).__name__)

    def __enter__(self) -> "ServerRuntime":
        if self._closed:
            raise RuntimeError("Server runtime is already closed.")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def _build_policy(
    identity: LocalIdentityProvider,
    settings: Settings,
) -> WorkspacePolicy:
    principal = identity.context.principal_id
    grants: list[WorkspaceGrant] = []
    for item in settings.workspaces:
        if not item.enabled:
            continue
        try:
            operations = frozenset(WorkspaceOperation(value) for value in item.operations)
        except ValueError as exc:
            raise ConfigurationError(
                f"Workspace '{item.name}' contains an unknown operation."
            ) from exc
        unsupported = operations - _SERVER_SUPPORTED_OPERATIONS
        if not operations or unsupported:
            raise ConfigurationError(
                f"Workspace '{item.name}' requests operations not supported by this server stage."
            )
        grants.append(
            WorkspaceGrant(
                principal_id=principal,
                workspace=item.name,
                operations=operations,
            )
        )
    return WorkspacePolicy(
        identity,
        grants,
        workspace_list_principals=(principal,),
    )


def create_server_runtime(settings: Settings | None = None) -> ServerRuntime:
    """Build a managed server runtime; callers must close it on shutdown."""
    settings = settings or load_settings()
    configure_logging(settings.log_level)

    registry = WorkspaceRegistry(
        tuple(Workspace(item.name, item.root, item.enabled) for item in settings.workspaces)
    )
    files = ReadOnlyWorkspaceFiles(registry)
    identity = LocalIdentityProvider()
    policy = _build_policy(identity, settings)
    fingerprints = ResourceFingerprintService(registry)
    text_reader = WorkspaceTextReadService(identity, policy, registry)

    create_enabled = any(
        item.enabled and "file.create" in item.operations
        for item in settings.workspaces
    )
    replace_enabled = any(
        item.enabled and "file.replace" in item.operations
        for item in settings.workspaces
    )
    recovery_enabled = any(
        item.enabled and "file.recover" in item.operations
        for item in settings.workspaces
    )
    process_enabled = any(
        item.enabled and "process.execute" in item.operations
        for item in settings.workspaces
    )
    if process_enabled and not settings.process_tools:
        raise ConfigurationError("process.execute requires at least one configured process tool.")
    if process_enabled and sys.platform != "win32":
        raise ConfigurationError("process.execute is supported only by the Windows local approval runtime.")
    if replace_enabled != recovery_enabled:
        raise ConfigurationError("file.replace and file.recover must be enabled together.")
    if (create_enabled or replace_enabled) and sys.platform != "win32":
        enabled = "file.replace/file.recover" if replace_enabled else "file.create"
        raise ConfigurationError(
            f"{enabled} is supported only by the Windows local approval runtime."
        )

    journal: CreateTransactionJournal | None = None
    replace_journal: ReplaceTransactionJournal | None = None
    approval_store: ApprovalStore | None = None
    create_service: CreateApplicationService | None = None
    replace_service: ReplaceApplicationService | None = None
    recovery_service: ReplaceRecoveryApplicationService | None = None
    process_service: ProcessApplicationService | None = None
    process_tools = ProcessToolRegistry(settings.process_tools) if process_enabled else ProcessToolRegistry()
    journal_guard: WindowsPrivateStateDirectory | None = None
    replace_journal_guard: WindowsPrivateStateDirectory | None = None
    approval_guard: WindowsPrivateStateDirectory | None = None
    try:
        if create_enabled:
            journal_guard = WindowsPrivateStateDirectory.open_default()
            journal = CreateTransactionJournal.from_private_state_directory(journal_guard)
            journal_guard = None  # ownership transferred to the journal

        if replace_enabled:
            replace_journal_guard = WindowsPrivateStateDirectory.open_default()
            replace_journal = ReplaceTransactionJournal.from_private_state_directory(
                replace_journal_guard
            )
            replace_journal_guard = None  # ownership transferred to the replace journal

        if create_enabled or replace_enabled or process_enabled:
            approval_guard = WindowsPrivateStateDirectory.open_default()
            approval_store = ApprovalStore.from_private_state_directory(approval_guard)
            approval_guard = None  # ownership transferred to the approval store

            approval_service = ApprovalService(approval_store)
            commit_validation = CommitValidationService(
                identity_provider=identity,
                policy=policy,
                registry=registry,
                fingerprints=fingerprints,
                approvals=approval_store,
            )
            previews = FilePreviewService(fingerprints)

            if process_enabled:
                process_service = ProcessApplicationService(
                    identity_provider=identity,
                    policy=policy,
                    registry=registry,
                    tools=process_tools,
                    approval_service=approval_service,
                    approval_store=approval_store,
                )

            if create_enabled:
                assert journal is not None
                create_service = CreateApplicationService(
                    identity_provider=identity,
                    policy=policy,
                    registry=registry,
                    previews=previews,
                    approval_service=approval_service,
                    commit_validation=commit_validation,
                    journal=journal,
                    adapter=WindowsJournalledCreateAdapter(),
                )

            if replace_enabled:
                assert replace_journal is not None
                replace_service = ReplaceApplicationService(
                    identity_provider=identity,
                    policy=policy,
                    registry=registry,
                    previews=previews,
                    approval_service=approval_service,
                    approval_store=approval_store,
                    commit_validation=commit_validation,
                    journal=replace_journal,
                    adapter=WindowsJournalledReplaceAdapter(),
                )
                if recovery_enabled:
                    recovery_service = ReplaceRecoveryApplicationService(
                        identity_provider=identity,
                        policy=policy,
                        registry=registry,
                        approval_service=approval_service,
                        approval_store=approval_store,
                        journal=replace_journal,
                    )

        server = MCPServer(
            settings.app_name,
            version=__version__,
            log_level=settings.log_level,
        )

        @server.tool()
        def get_server_status() -> dict[str, str]:
            """Return non-sensitive runtime information about this DevBridge instance."""
            if process_enabled:
                stage = "phase-3-approved-process-execution"
            elif replace_enabled:
                stage = "phase-2c-approved-replace-with-recovery"
            elif create_enabled:
                stage = "phase-2c-approved-create"
            else:
                stage = "phase-2c-authorized-mcp-text-read"
            configured_mutations = create_enabled or replace_enabled or process_enabled
            return {
                "name": settings.app_name,
                "version": __version__,
                "stage": stage,
                "transport": identity.context.transport.value,
                "identity_assurance": identity.context.identity_assurance.value,
                "identity_boundary": "local_process_boundary",
                "session_scope": "server_process",
                "workspace_access": (
                    "configured_per_workspace" if configured_mutations else "read_only"
                ),
                "workspace_policy_version": policy.policy_version,
                "file_create_enabled": str(create_enabled).lower(),
                "file_replace_enabled": str(replace_enabled).lower(),
                "file_recovery_enabled": str(recovery_enabled).lower(),
                "process_execution_enabled": str(process_enabled).lower(),
                "process_tool_count": str(len(settings.process_tools)),
            }

        @server.tool()
        def list_workspaces() -> list[dict[str, str]]:
            """List enabled workspaces registered in the local configuration."""
            policy.authorize_workspace_listing(identity.context)
            return registry.list_workspaces()

        @server.tool()
        def list_directory(workspace: str, path: str = "") -> dict[str, object]:
            """List one directory level inside a registered workspace; links are never followed."""
            try:
                policy.authorize(identity.context, workspace, WorkspaceOperation.DIRECTORY_LIST)
                return files.list_directory(workspace, path)
            except DomainError as exc:
                return {"error": exc.code.value, "message": exc.message}

        @server.tool()
        def read_text_file(workspace: str, path: str) -> dict[str, object]:
            """Read a bounded UTF-8 text file through the authorized workspace service."""
            try:
                return text_reader.read_text_file(identity.context, workspace, path)
            except DomainError as exc:
                return {"error": exc.code.value, "message": exc.message}

        if process_service is not None:
            @server.tool()
            def prepare_process_run(
                workspace: str,
                tool_id: str,
                arguments: list[str],
                working_directory: str = "",
            ) -> dict[str, object]:
                """Preview a configured process invocation and request trusted local approval."""
                try:
                    response = process_service.prepare_and_request_approval(
                        request_context=identity.context,
                        workspace=workspace,
                        tool_id=tool_id,
                        arguments=arguments,
                        working_directory=working_directory,
                    )
                    return {
                        "request_id": response.request_id,
                        "state": response.state.value,
                        "target": response.target,
                        "effect": response.effect,
                        "preview": response.preview,
                        "impact": response.impact,
                        "expires_at": response.expires_at,
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message}
                except ProcessApplicationError as exc:
                    return {"error": "process_approval_failed", "message": str(exc)}
                except Exception as exc:
                    logger.error("Process approval request failed (%s).", type(exc).__name__)
                    return {
                        "error": "process_approval_failed",
                        "message": "The trusted process approval request could not be completed.",
                    }

            @server.tool()
            def commit_process_run(request_id: str) -> dict[str, object]:
                """Execute one approved configured process; no executable or argument values are accepted."""
                try:
                    response = process_service.commit_approved(
                        request_context=identity.context,
                        request_id=request_id,
                    )
                    return {
                        "request_id": response.request_id,
                        "tool_id": response.tool_id,
                        "workspace": response.workspace,
                        "working_directory": response.working_directory,
                        "working_directory_absolute_path": response.working_directory_absolute_path,
                        "process_id": response.process_id,
                        "exit_code": response.exit_code,
                        "timed_out": response.timed_out,
                        "output_limit_exceeded": response.output_limit_exceeded,
                        "stdout": response.stdout,
                        "stderr": response.stderr,
                        "executable_sha256": response.executable_sha256,
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message}
                except ProcessApplicationError as exc:
                    return {"error": "process_failed", "message": str(exc)}
                except Exception as exc:
                    logger.error("Process commit failed (%s).", type(exc).__name__)
                    return {
                        "error": "process_failed",
                        "message": "The approved process could not be completed.",
                    }

        if create_service is not None:
            @server.tool()
            def prepare_create_file(
                workspace: str,
                path: str,
                content: str,
            ) -> dict[str, object]:
                """Preview a new file and request explicit approval in the trusted local Windows UI."""
                try:
                    response = create_service.prepare_and_request_approval(
                        request_context=identity.context,
                        workspace=workspace,
                        relative_path=path,
                        content=content,
                    )
                    return {
                        "request_id": response.request_id,
                        "state": response.state.value,
                        "target": response.target,
                        "effect": response.effect,
                        "preview": response.preview,
                        "impact": response.impact,
                        "expires_at": response.expires_at,
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message}
                except CreateApplicationError as exc:
                    return {"error": "create_approval_failed", "message": str(exc)}
                except Exception as exc:
                    logger.error("Create approval request failed (%s).", type(exc).__name__)
                    return {
                        "error": "create_approval_failed",
                        "message": "The trusted approval request could not be completed.",
                    }

            @server.tool()
            def commit_create_file(request_id: str) -> dict[str, object]:
                """Commit one previously approved create request; no path/content arguments are accepted."""
                try:
                    response = create_service.commit_approved(
                        request_context=identity.context,
                        request_id=request_id,
                    )
                    return {
                        "transaction_id": response.transaction_id,
                        "workspace": response.workspace,
                        "path": response.relative_path,
                        "size_bytes": response.size_bytes,
                        "sha256": response.sha256,
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message}
                except CreateApplicationError as exc:
                    return {
                        "error": "create_failed",
                        "message": str(exc),
                        "transaction_id": exc.transaction_id,
                        "journal_state": exc.journal_state,
                    }
                except Exception as exc:
                    logger.error("Create commit failed (%s).", type(exc).__name__)
                    return {
                        "error": "create_failed",
                        "message": "The create operation failed; inspect the transaction journal before retrying.",
                    }

        if replace_service is not None:
            @server.tool()
            def prepare_replace_file(
                workspace: str,
                path: str,
                content: str,
            ) -> dict[str, object]:
                """Preview replacing an existing UTF-8 text file and request trusted local approval."""
                try:
                    response = replace_service.prepare_and_request_approval(
                        request_context=identity.context,
                        workspace=workspace,
                        relative_path=path,
                        content=content,
                    )
                    return {
                        "request_id": response.request_id,
                        "state": response.state.value,
                        "target": response.target,
                        "effect": response.effect,
                        "preview": response.preview,
                        "impact": response.impact,
                        "expires_at": response.expires_at,
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message}
                except ReplaceApplicationError as exc:
                    return {"error": "replace_approval_failed", "message": str(exc)}
                except Exception as exc:
                    logger.error("Replace approval request failed (%s).", type(exc).__name__)
                    return {
                        "error": "replace_approval_failed",
                        "message": "The trusted replacement approval request could not be completed.",
                    }

            @server.tool()
            def commit_replace_file(request_id: str) -> dict[str, object]:
                """Commit one approved replacement; no path or content arguments are accepted."""
                try:
                    response = replace_service.commit_approved(
                        request_context=identity.context,
                        request_id=request_id,
                    )
                    return {
                        "transaction_id": response.transaction_id,
                        "approval_request_id": response.approval_request_id,
                        "workspace": response.workspace,
                        "path": response.relative_path,
                        "backup_path": response.backup_relative_path,
                        "size_bytes": response.size_bytes,
                        "sha256": response.sha256,
                        "original_sha256": response.original_sha256,
                        "backup_retained": True,
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message}
                except ReplaceApplicationError as exc:
                    return {
                        "error": "replace_failed",
                        "message": str(exc),
                        "transaction_id": exc.transaction_id,
                        "journal_state": exc.journal_state,
                    }
                except Exception as exc:
                    logger.error("Replace commit failed (%s).", type(exc).__name__)
                    return {
                        "error": "replace_failed",
                        "message": "The replace operation failed; inspect the transaction journal and recovery candidates.",
                    }

        if recovery_service is not None:
            @server.tool()
            def list_replace_recovery_candidates(workspace: str) -> dict[str, object]:
                """List unfinished replacement transactions for one authorized workspace."""
                try:
                    return {
                        "candidates": list(
                            recovery_service.list_recovery_candidates(
                                request_context=identity.context,
                                workspace=workspace,
                            )
                        )
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message, "candidates": []}

            @server.tool()
            def prepare_file_recovery(transaction_id: str) -> dict[str, object]:
                """Inspect one unfinished replacement transaction and request separate recovery approval."""
                try:
                    response = recovery_service.prepare_and_request_approval(
                        request_context=identity.context,
                        transaction_id=transaction_id,
                    )
                    return {
                        "request_id": response.request_id,
                        "state": response.state.value if response.state is not None else None,
                        "action": response.action.value,
                        "target": response.target,
                        "effect": response.effect,
                        "preview": response.preview,
                        "impact": response.impact,
                        "expires_at": response.expires_at,
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message}
                except ReplaceRecoveryApplicationError as exc:
                    return {"error": "recovery_approval_failed", "message": str(exc)}
                except Exception as exc:
                    logger.error("Recovery approval request failed (%s).", type(exc).__name__)
                    return {
                        "error": "recovery_approval_failed",
                        "message": "The trusted recovery approval request could not be completed.",
                    }

            @server.tool()
            def commit_file_recovery(request_id: str) -> dict[str, object]:
                """Execute one separately approved recovery action; no path or action arguments are accepted."""
                try:
                    response = recovery_service.commit_approved(
                        request_context=identity.context,
                        request_id=request_id,
                    )
                    return {
                        "transaction_id": response.transaction_id,
                        "approval_request_id": response.approval_request_id,
                        "workspace": response.workspace,
                        "path": response.relative_path,
                        "action": response.action.value,
                        "resulting_state": response.resulting_state,
                        "reason": response.reason,
                    }
                except DomainError as exc:
                    return {"error": exc.code.value, "message": exc.message}
                except ReplaceRecoveryApplicationError as exc:
                    return {"error": "recovery_failed", "message": str(exc)}
                except Exception as exc:
                    logger.error("Recovery commit failed (%s).", type(exc).__name__)
                    return {
                        "error": "recovery_failed",
                        "message": "The recovery operation failed; inspect the transaction journal before retrying.",
                    }

        logger.info(
            "DevBridge MCP server configured (version=%s, enabled_workspaces=%d, file_create=%s, file_replace=%s, file_recover=%s, process_execute=%s).",
            __version__,
            len(registry.list_workspaces()),
            create_enabled,
            replace_enabled,
            recovery_enabled,
            process_enabled,
        )
        return ServerRuntime(
            server=server,
            create_service=create_service,
            replace_service=replace_service,
            recovery_service=recovery_service,
            process_service=process_service,
            approval_store=approval_store,
            journal=journal,
            replace_journal=replace_journal,
        )
    except BaseException:
        for resource in (process_service, recovery_service, replace_service, create_service):
            if resource is not None:
                try:
                    resource.close()
                except Exception:
                    pass
        if approval_store is not None:
            approval_store.close()
        if journal is not None:
            journal.close()
        elif journal_guard is not None and not journal_guard.closed:
            journal_guard.close()
        if replace_journal is not None:
            replace_journal.close()
        elif replace_journal_guard is not None and not replace_journal_guard.closed:
            replace_journal_guard.close()
        if approval_guard is not None and not approval_guard.closed:
            approval_guard.close()
        raise


def create_server() -> MCPServer:
    """Compatibility wrapper for read-only callers; use create_server_runtime for managed mutation."""
    runtime = create_server_runtime()
    if (
        runtime.create_service is not None
        or runtime.replace_service is not None
        or runtime.recovery_service is not None
        or runtime.process_service is not None
    ):
        runtime.close()
        raise ConfigurationError(
            "A mutation-enabled server has managed state handles; use create_server_runtime() and close the runtime."
        )
    return runtime.server
