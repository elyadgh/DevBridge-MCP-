# Approved create application service

## Purpose

This internal service coordinates the complete create-only application flow:

`preview → trusted local approval → commit revalidation → PREPARING journal → Windows journalled create`

It is not registered as an MCP tool and does not change the server's current read-only behavior.

## Request and approval flow

- Require the exact server-owned RequestContext from LocalIdentityProvider.
- Require an explicit FILE_CREATE grant for the exact registered workspace. The
  default WorkspacePolicy.read_only() does not grant creation.
- Generate a server-side PreparedFileOperation through FilePreviewService. The
  target must be missing; content is strict UTF-8 text, NUL-free, and bounded to
  8 KiB.
- Request approval through ApprovalService and the trusted local Windows UI.
- Store the immutable prepared operation in a bounded in-memory map only when the
  trusted UI returns APPROVED. The map entry binds request ID, client, session,
  workspace, and expiry. Capacity is limited to 128 outstanding approved previews.
- The model receives a request ID and display summary, not a mutable prepared
  operation object or a way to supply replacement commit arguments.

## Commit flow

- Accept only the request ID and the active server-owned RequestContext.
- Verify that the in-memory preview belongs to the same client/session and has
  not expired; remove it before validation so it is one-use.
- CommitValidationService rechecks identity, explicit workspace policy, policy
  version, and the current resource fingerprint, then atomically consumes the
  exact approval binding.
- Persist PREPARING in CreateTransactionJournal with workspace, relative path,
  random stage name, parent HANDLE identity chain, content SHA-256, and byte size.
- Invoke WindowsJournalledCreateAdapter. It rechecks the held parent chain,
  stages through a held HANDLE, flushes/read-backs exact bytes, publishes without
  replacement, and records PUBLISHED.
- Verify the returned file identity, content digest/size, and final PUBLISHED
  journal state before returning success.

## Restart, replay, and failure behavior

- The in-memory approved-preview map is lost on process restart. ApprovalStore
  expires any persisted PENDING/APPROVED requests during initialization.
- Rejected, expired, foreign-session, missing, replayed, or stale approvals
  cannot reach the adapter.
- If approval is consumed but journal creation fails, no filesystem operation
  has started; a new preview and approval are required.
- If the adapter fails, the response includes the transaction ID and last
  journal state. The transaction must be inspected before retrying.
- Closing the service clears all in-memory approved previews.
- The service caps outstanding approved previews at 128.

## Storage

Production Windows wiring must create two independent guards beneath
%LOCALAPPDATA%\DevBridgeMCP:

- `CreateTransactionJournal.from_private_state_directory(guard)` for
  `create.sqlite3`.
- `ApprovalStore.from_private_state_directory(guard)` for
  `approvals.sqlite3`.

Each store owns a separate directory HANDLE guard. Both guards must remain open
for the full lifetime of their SQLite stores and be closed during orderly server
shutdown.

## Boundary

This service is not wired into the MCP server. No create MCP tool is registered,
and the default policy remains read-only. A later server-integration phase must
add explicit per-workspace opt-in for FILE_CREATE, instantiate the services with
the guarded databases, and expose only narrow preview/commit request IDs.
Replace, move, delete, command execution, and remote transport remain disabled.
