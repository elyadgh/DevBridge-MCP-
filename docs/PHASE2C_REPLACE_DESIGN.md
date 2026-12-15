# Phase 2C — Replace text-file operation design checkpoint

## Status

Design checkpoint. A Windows handle-relative backup-then-publish spike and journalled adapter now exist, but this document does not enable replacement in MCP.

The current supported mutation remains opt-in, approval-gated creation of a new UTF-8 text file on Windows local STDIO. Existing targets must never be replaced by the create operation. The replace operation is a separate capability and must not be added to the current workspace allow-list until its native filesystem protocol, recovery model, and MCP integration pass their own review.

## Scope

The first replace increment is limited to replacing the complete contents of one existing regular UTF-8 text file inside one explicitly authorized workspace.

Included:
- One existing regular file; no directories, links, reparse points, alternate data streams, or hard-linked files.
- Strict UTF-8 input and output; reject NUL/binary content.
- Bounded old and new content; retain the existing 1 MiB file-read limit and 8 KiB approval-preview limit unless a separately reviewed limit change is made.
- Same-volume staging and a recoverable backup of the original.
- Explicit trusted Windows UI approval and one-time commit.
- Exact old/new identity, digest, size, workspace, session, policy-version, and parent-identity binding.

Excluded:
- Create semantics or implicit create-if-missing.
- Partial/range edits, patch application, encoding conversion, metadata/ACL changes.
- Directory replacement, symbolic links, junctions, reparse points, hard links, ADS, cross-volume work.
- Delete, move, shell/process execution, Git commands, remote transport, and multi-client authentication.

## MCP contract (proposed, not registered)

Two separate tools are proposed:

- `prepare_replace_file(workspace, path, content)`
- `commit_replace_file(request_id)`

The commit tool must accept only the opaque request ID. It must not accept a path, content, expected hash, backup path, or approval decision.

The prepare operation must:
1. Resolve the server-owned local request context and explicit FILE_REPLACE grant.
2. Resolve the exact target and parent through the supported Windows handle-relative resolver.
3. Open the target without following reparse points and reject directories, unsupported objects, or link counts other than one.
4. Read the old bytes from the same held target HANDLE, verify metadata before/after, decode strict UTF-8, and enforce size limits.
5. Compute old and proposed new SHA-256 and byte lengths in trusted application code.
6. Generate a bounded unified diff; if the diff cannot be displayed completely within the reviewed limit, reject rather than silently truncate the approval evidence.
7. Bind the target file identity, complete parent identity chain, old digest/size, new digest/size, canonical relative path, workspace, operation, policy version, and resource fingerprint into the approval.
8. Display the exact target, old/new sizes and hashes, diff, and backup/recovery effect in the trusted local UI.

No mutation may occur during prepare.

## Commit validation

Immediately before commit:
- Revalidate the active server-owned identity/session.
- Revalidate the explicit FILE_REPLACE workspace grant and policy version.
- Reopen the target relative to the held parent HANDLE and require the same volume/file ID, regular-file type, one-link topology, and old content digest/size.
- Revalidate the full parent HANDLE identity chain.
- Revalidate that the target is not delete-pending and no unsupported sharing/topology condition exists.
- Consume the exact persisted approval once; stale or mismatched state invalidates it.
- Never accept replacement bytes from the commit request. Recover the new bytes only from the server-held prepared capability, bound to the approved digest and size.

Any mismatch, ambiguity, expiry, replay, restart, UI/IPC failure, or storage failure means no replacement.

## Staging and backup requirements

The implementation must not use a path-based `open()`, `os.replace()`, or `Path.replace()` as its security boundary.

Before implementation is accepted, a Windows-native spike must prove the chosen operation sequence using held parent and file HANDLEs on the supported local fixed-NTFS profile.

Required properties:
- Create a high-entropy staging object exclusively in the target directory, anchored to the held parent HANDLE.
- Write only the approved new bytes through the staging HANDLE; require full write progress, flush, verify file identity/size/link count, and read back/hash from the same HANDLE.
- Persist `BACKUP_PRESERVE_PENDING` before renaming the original; preserve the original bytes as a recoverable backup until the replacement is durably reconciled.
- Never delete or overwrite an unrelated object that appears at a stage, target, or backup name.
- Publish only through a verified handle-relative native operation; no path-based fallback.
- Verify the final target name resolves to the exact staged file identity and approved new digest/size.
- Verify the backup name, when required by the selected protocol, resolves to the exact original file identity and approved old digest/size.
- Cleanup only exact objects through held HANDLEs after rechecking their identity and topology.

### Required design decision before coding

The Windows API sequence must be selected only after a dedicated prototype compares:

1. A native replace operation with an explicit backup name, if it can be anchored to verified directory/file HANDLE identities without reopening attacker-controlled textual paths.
2. A handle-relative backup-then-publish sequence using exclusive no-replace renames. This preserves recoverability but may expose a short interval where the target name is absent; that visibility gap must be explicitly accepted or rejected.
3. Any other native protocol supported by evidence from Windows CI and race tests.

Do not claim atomic replacement if the selected protocol has a visible multi-rename gap. Do not choose `ReplaceFileW` or another path-based API merely because it offers a backup parameter; the path/handle race boundary must be demonstrated first.

If no protocol satisfies the required security and recovery properties, keep FILE_REPLACE unsupported.

## Journal model

Do not silently reinterpret existing create-only journal rows as replacement transactions. Extend the schema with an explicit operation discriminator and versioned fields, or use a separate replacement journal.

A replacement record must bind at least:
- Transaction ID, schema version, operation = file.replace.
- Workspace and canonical relative target path.
- Complete parent identity chain.
- Original target volume/file ID, type, link count, old SHA-256 and byte length.
- Staging name and exact staging file identity when known.
- Backup name and exact backup identity when known.
- Approved new SHA-256 and byte length.
- State transitions and bounded failure classification.

Proposed states (final names may change after the prototype):
- PREPARING
- STAGED
- READY
- BACKUP_PRESERVE_PENDING
- BACKUP_PRESERVED
- PUBLISHED
- STAGE_CLEANUP_PENDING
- RESTORED
- CLEANUP_PENDING
- ABORTED
- RECOVERY_REQUIRED

Every state transition must be transactional and monotonic. Recovery must inspect the exact names relative to a held parent HANDLE, compare identities and content hashes from held file HANDLEs, and never replay a write or rename simply because an approval exists.

## Recovery rules

- Before the original is moved or atomically replaced, failure must leave the original target unchanged.
- If the original-preserve intent is journalled but the rename may or may not have completed, recovery must distinguish the exact original still at target from the exact original already at backup. It must never infer success from a missing name alone.
- If the original has been preserved as a backup but the new target is not published, recovery may restore only the exact original backup identity after proving the target name is absent; otherwise quarantine for manual review.
- If the new target is published but the journal is not updated, recovery may reconcile only when target identity and new digest/size match the journalled stage identity and approved content.
- If both target and backup exist, verify both exact identities and contents before any cleanup.
- If a target or backup name resolves to an unrelated identity, do not delete, overwrite, or rename it.
- If content differs from the journal, preserve all artifacts and require manual review.
- Never remove the only verified copy of the original or approved replacement.
- Recovery is explicit and auditable; no automatic replay at server startup in the first release.

## Test matrix

Windows-only native tests must cover:
- Existing target identity and old content binding.
- Old file changed after preview and after approval.
- Parent directory renamed/replaced after preview.
- Target replaced by symlink/junction/reparse point or hard-link alias.
- Target created/removed/substituted during staging and publication.
- Stage and backup name collisions.
- Partial write, flush failure, read-back mismatch, rename failure, and cleanup failure.
- Crash injection before/after every journal and namespace transition.
- Recovery of each known state and quarantine of ambiguous states.
- Preservation of the original file for every failure before successful publication.
- Preservation of both original backup and new target when cleanup is uncertain.
- Replay, expiry, rejected approval, cross-session use, and policy-version change.
- Concurrent readers and incompatible writer/delete handles.
- No path-based reopen, rename, or cleanup fallback.

Ubuntu CI should run portable schema, preview, authorization, journal, and state-machine tests; it must skip Windows-native filesystem integration tests explicitly.

## Enablement gate

FILE_REPLACE may be added to supported workspace operations only after:
- The native prototype demonstrates the selected handle-relative protocol on supported Windows CI.
- The journal/recovery implementation passes process-interruption tests.
- The original file is preserved on all injected pre-publication failures.
- The final target and backup identities/content are verified.
- MCP end-to-end tests cover approve, reject, replay, stale state, and successful replacement.
- Windows and Ubuntu CI pass.
- Documentation describes any visibility gap, filesystem profile restriction, and remaining non-goals accurately.

Until every gate passes, configuration containing `file.replace` must continue to fail closed.
