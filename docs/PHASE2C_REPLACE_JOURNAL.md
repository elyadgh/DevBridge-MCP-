# Replace Transaction Journal

## Scope and status

The replacement journal is an additive state machine stored in the same protected SQLite database as the create-only journal. It does not reuse or reinterpret create transaction rows.

The journal is a standalone service and is not registered in MCP. The Windows recovery executor now exists as a separate component, but the application service that requests/consumes trusted recovery approvals is not yet connected. The journal itself does not perform filesystem operations.

## Persisted binding

Each record contains:
- Transaction ID, workspace and canonical workspace-relative path.
- Complete parent-directory HANDLE identity chain.
- Original target volume/file identity.
- Unique stage and backup names.
- Original and proposed replacement SHA-256 digests and byte lengths.
- Exact stage identity after it is created.
- Exact backup identity after the original has been preserved.
- State timestamps, bounded recovery reason, and append-only audit events.

The journal stores metadata only; it never stores file contents, approval tokens, or client-supplied commit data.

## State machine

`PREPARING → STAGED → READY → BACKUP_PRESERVE_PENDING → BACKUP_PRESERVED → PUBLISHED`

Recovery adds the explicit states `STAGE_CLEANUP_PENDING` and `RESTORED`.

- **PREPARING:** intent is durable before the staging object is created. The original identity and old/new digests are already bound.
- **STAGED:** the stage name is bound to a verified same-volume file HANDLE identity.
- **READY:** same-HANDLE read-back verified the exact approved new digest and size.
- **BACKUP_PRESERVE_PENDING:** durable intent is recorded before the original target HANDLE is renamed. Recovery distinguishes the pre-rename state (target original, backup absent) from the post-rename/pre-journal state (target absent, backup is the exact original).
- **BACKUP_PRESERVED:** the backup HANDLE identity equals the original target identity, and absence of the original target name was confirmed relative to the held parent HANDLE.
- **PUBLISHED:** the target name was reopened and verified to identify the exact staged object with the approved new digest and size.
- **STAGE_CLEANUP_PENDING:** durable intent recorded before deleting the exact stage HANDLE. It allows recovery to distinguish a stage that remains from one whose deletion completed before a crash.
- **RESTORED:** the exact original file is back at the target name, and both stage and backup names are confirmed absent.
- **CLEANUP_PENDING:** reserved for a separately authorized backup-retention workflow. No backup cleanup implementation exists.
- **ABORTED:** allowed only before backup preservation, with the original identity and old content unchanged. STAGED/READY abort additionally requires external cleanup of the exact stage HANDLE.
- **RECOVERY_REQUIRED:** a bounded reason is recorded; no automatic recovery is attempted.

Transitions use SQLite `BEGIN IMMEDIATE`, conditional state updates, and an audit event in the same transaction. Replays and out-of-order transitions fail.

## Recovery contract

The journal only exposes incomplete records. It does not infer that a missing name is absent unless an external observer has completed a handle-relative observation. It never replays a rename, restores a backup, deletes a stage, or removes a backup.

A separate pure recovery classifier and Windows HANDLE-based executor exist. The executor is not yet exposed through the application service/MCP. Ambiguous identity, content, or namespace observations must result in manual review.

## Storage

The production constructor is `from_private_state_directory()`. It retains a verified private Windows state-directory guard and uses the existing `create.sqlite3` database. Replacement tables are additive and separate from create tables. The portable constructor exists for unit tests only.

The journal uses SQLite full synchronous mode, bounded record/active counts, parameterized queries, schema-version checks, symlink rejection, and POSIX mode 0600 where applicable. It does not claim protection against malicious code running as the same user, administrators, or kernel-level access.

## Enablement

This journal alone does not enable `file.replace`. MCP integration remains disabled until the native replacement protocol, crash recovery, explicit trusted approval binding, adversarial Windows tests, and end-to-end tests all pass.
