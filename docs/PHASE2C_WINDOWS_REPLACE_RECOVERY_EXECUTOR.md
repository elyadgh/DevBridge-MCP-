# Windows Replace Recovery Executor

## Status and invocation boundary

The executor performs only narrowly scoped recovery actions on Windows. It is not registered as an MCP tool and is never called during startup. The only supported caller must first obtain a fresh HANDLE-based namespace snapshot, derive the action from the pure classifier, present a separate trusted `file.recover` approval, and atomically consume that approval with exact argument and resource-fingerprint binding.

The executor rejects approvals that are pending, merely approved, expired, already used, associated with another client/session/workspace, or bound to different observations.

## Supported actions

- `ABORT_NO_STAGE`: journal-only abort when the original target is unchanged and the stage/backup names are confirmed absent.
- `REMOVE_EXACT_STAGE`: first persist `STAGE_CLEANUP_PENDING`, then set delete disposition on the exact stage HANDLE. After closing the snapshot, observe again and verify the stage name is absent and the original/backup state is unchanged.
- `RESTORE_ORIGINAL_BACKUP`: rename the exact backup HANDLE to the target name relative to the held parent HANDLE with `ReplaceIfExists=FALSE`. Then reopen and verify the exact original identity and old digest, and confirm stage/backup names are absent.
- `MARK_PUBLISHED`: journal-only reconciliation after the exact staged object is already at the target name and the original backup is intact.
- `MARK_RESTORED`: journal-only reconciliation after the exact original is already back at the target name and stage/backup names are absent.

No action deletes or replaces an object by path. No fallback to `os.replace`, `ReplaceFileW`, or shell commands exists.

## Crash behavior

Before deleting a stage, the executor durably records `STAGE_CLEANUP_PENDING`. If the process stops before deletion, the exact stage remains and can be re-approved for cleanup. If it stops after delete disposition but before journal reconciliation, a fresh HANDLE observation can establish that the stage name is absent and either:
- mark the transaction ABORTED if the original target remains; or
- proceed to a separate approval for restoring the preserved original backup.

Backup restoration uses a no-replace handle-relative rename. If a target appears after observation, the rename fails and does not overwrite it. If the rename succeeds but the process stops before the journal update, the next observation sees the exact original at the target name and can reconcile `RESTORED` without a second rename.

## Approval binding

The `file.recover` approval is separate from the original `file.replace` approval. Its arguments and resource fingerprint bind:
- transaction ID, workspace, relative path, parent path, target/stage/backup names, and journal state;
- full parent HANDLE identity chain;
- original, stage and backup identities;
- old/new content hashes and byte lengths;
- target/stage/backup observations, including link counts and unsafe metadata flags;
- exact recovery action.

The executor requires an `ApprovalRecord` in CONSUMED state and verifies client ID, session ID, workspace, operation, exact arguments, and resource fingerprint before any mutation.

## Remaining gates

This executor is not yet connected to an application service or MCP tools. The service must create the approval through the trusted desktop approval adapter, re-open the workspace and parent HANDLE chain at commit time, obtain a fresh snapshot, compare the exact binding, consume the approval, and only then invoke the executor.

No automatic startup replay, backup deletion, cleanup policy, remote recovery, or power-loss durability claim is included.
