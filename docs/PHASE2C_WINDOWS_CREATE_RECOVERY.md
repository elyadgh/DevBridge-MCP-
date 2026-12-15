# Explicit Windows create transaction recovery executor

## Scope

This checkpoint orchestrates the create transaction journal and pure recovery
classifier using the shared WindowsRecoveryFile primitive. It is invoked for one
specific transaction by an application caller; it is not a server-startup hook,
MCP tool, approval consumer, or create retry.

The caller must resolve the workspace through the trusted workspace registry
and pass its exact root path. The persisted workspace label is not a path.

## Recovery process

1. Open the configured local fixed-NTFS workspace root and hold the complete
   WindowsDirectoryChain through the transaction's parent directory.
2. Compare every volume/file-ID token in the held parent chain with the chain
   persisted in the journal. A mismatch moves the transaction to
   RECOVERY_REQUIRED.
3. Open stage and target leaf names only through
   WindowsRecoveryFile.open_relative(parent, name). This uses the held parent
   HANDLE and a no-follow native open. Only the helper's authoritative
   STATUS_OBJECT_NAME_NOT_FOUND result means confirmed absence. Access denied,
   sharing violations, other NTSTATUS values, or metadata errors are not absence.
4. Query identity, size, and link count from the opened HANDLE. The shared helper
   rejects directories, reparse points, delete-pending files, multiple hard links,
   and objects outside the current 8 KiB create-file cap.
5. For READY records, if a file's identity matches the journalled stage identity,
   call read_digest() on that same HANDLE and compare SHA-256 and byte count with
   the approved journal values.

## Exact stage cleanup

A STAGED or READY record is eligible for cleanup only when the stage name still
identifies the exact file object recorded in the journal. The executor:

- Opens the stage with DELETE access through WindowsRecoveryFile.
- Rechecks identity and single-link topology on that DELETE-capable HANDLE.
- For READY, reads the stage content from the same DELETE-capable HANDLE and
  requires the approved digest and byte count to match.
- Opens the target while the stage DELETE HANDLE remains held. Sharing or
  identity conflicts are treated as unsafe; cleanup is not attempted.
- Refuses deletion when the target identifies the same file object.
- Calls mark_delete(expected_identity) on the exact stage HANDLE; this is a
  handle operation, not a path-based delete.
- Closes the DELETE HANDLE, then reopens the stage name relative to the held
  parent. Only a confirmed missing-name result proves the stage name is gone.
- Reopens the target and verifies it is either a different handle-identified
  file or authoritatively absent before recording ABORTED.

A replaced stage, hard link, reparse point, directory, delete-pending file,
changed parent chain, unexpected open error, content mismatch, cleanup failure,
or ambiguous observation is quarantined as RECOVERY_REQUIRED. No unrelated
target is overwritten or removed.

## READY and PUBLISHED recovery

A READY record is marked PUBLISHED only when the target resolves to the exact
journalled stage identity and its same-HANDLE SHA-256 and byte count match the
approved values. The executor never repeats the write or rename.

A PUBLISHED record is kept only while the target still resolves to the recorded
file identity and the stage name is absent. The content is not required to remain
unchanged after publication because later user edits are legitimate. The shared
WindowsRecoveryFile currently enforces the 8 KiB inspection cap, so a target
that grows beyond that cap is conservatively sent to manual review.

## Non-claims and remaining gates

- Recovery is never run automatically at server startup.
- The executor does not search for moved stages, create files, retry writes or
  renames, consume approvals, or expose an MCP tool.
- All file operations use held directory/file HANDLEs; there is no path-based
  delete fallback.
- The journal must reside in a private application-state directory. Windows ACL
  provisioning is not included yet and remains a production blocker.
- Process-kill injection at every journal/filesystem transition and randomized
  hard-link/race stress remain outstanding.
- This does not establish universal race freedom, protection from a compromised
  same-user process/kernel/filter, or power-loss durability.
- Replace, move, user-file deletion, process execution, and remote access remain
  separate disabled phases.

## Tests

Windows CI tests cover exact-stage cleanup, unrelated-target preservation,
stage-name substitution, READY target reconciliation, READY digest mismatch,
changed parent identity, access-denied lookup, injected cleanup failure,
hard-link alias rejection, and preservation of legitimate edits after PUBLISHED.
