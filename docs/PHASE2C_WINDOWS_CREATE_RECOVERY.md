# Windows create transaction recovery executor

## Scope

This checkpoint adds an explicitly invoked Windows recovery executor for the
journalled create-only workflow. The executor is not called automatically at
server startup and is not registered as an MCP tool. The journal-aware Windows
create adapter invokes it after operation failures; the application service and
trusted approval flow are not connected yet.

A caller must resolve the transaction's logical workspace through the trusted
workspace registry and pass that exact workspace root. The persisted workspace
label is never treated as a filesystem path.

## Handle-relative inspection

1. Open the workspace root on a local fixed NTFS volume and hold the complete
   directory HANDLE chain through the transaction's parent directory.
2. Deny delete sharing on renameable parent directories for the duration of
   recovery; compare the complete volume/file-ID chain with the journal.
3. Open the stage and target names relative to the held parent HANDLE using
   NtCreateFile with FILE_OPEN and FILE_OPEN_REPARSE_POINT.
4. Treat only STATUS_OBJECT_NAME_NOT_FOUND and STATUS_OBJECT_PATH_NOT_FOUND as
   confirmed absence. Access denied, sharing conflict, unexpected NTSTATUS, or
   metadata failure is an incomplete lookup and requires manual review.
5. Query file identity, size, link count, reparse attribute, directory attribute,
   and delete-pending state from the open HANDLE. Never trust a path-based stat.

For a READY target that has the exact journalled file ID, open it with read-data
access while denying new write/delete opens, hash its bounded contents from that
same HANDLE, and compare both SHA-256 and byte count with the journal before
marking PUBLISHED. A matching file ID with changed/unavailable content is not
accepted as a completed publication.

## Exact stage cleanup

A STAGED or READY transaction may be eligible for cleanup only when the stage
name still identifies the exact volume/file ID stored in the journal. The
executor then:

- reopens the stage name relative to the held parent HANDLE with DELETE access,
  no-follow semantics, and a restrictive share mode;
- rechecks identity, file type, delete-pending state, and link count on that
  exact HANDLE;
- reopens the target while the stage HANDLE is held and refuses cleanup if the
  target identifies the same file object;
- marks deletion through SetFileInformationByHandle(FileDispositionInfo) on
  the exact file HANDLE, never by a path string;
- closes the HANDLE, then verifies the staging name is absent and rechecks the
  target name;
- marks ABORTED only when the exact stage was removed and the target is either
  a different handle-identified object or authoritatively absent.

A replaced stage name, hard-link count other than one, reparse point, directory,
delete-pending object, changed parent chain, inaccessible name, cleanup failure,
or ambiguous result is quarantined as RECOVERY_REQUIRED. No unrelated target is
overwritten or removed.

## READY and PUBLISHED recovery

If a READY transaction's stage name is absent and the target name resolves to the
exact recorded file identity, the executor verifies the target's byte count and
SHA-256 from the same HANDLE and records PUBLISHED. It never replays the write
or rename.

For a PUBLISHED transaction, the executor verifies only that the target still
identifies the published file and that the stage name is absent. It does not
require the content to remain unchanged, because a file may have been edited
legitimately after the operation completed.

## Error handling and non-claims

- A lookup error is never interpreted as a missing file.
- The executor does not search for moved stage files, delete by path, retry a
  publication, reconstruct file content, consume an approval, or create a file.
- Process startup does not invoke recovery. A caller must explicitly request a
  single transaction recovery operation.
- The WindowsPrivateStateDirectory adapter now provisions and verifies a protected
  user/SYSTEM DACL. A live create service must open the journal with
  CreateTransactionJournal.from_private_state_directory and retain its guard;
  this integration is not connected yet.
- The native executor is limited to the supported local fixed-NTFS profile.
- This is not a proof against a compromised same-user process, kernel, storage
  stack, or filesystem filter. It does not make a power-loss durability claim.
- MCP integration remains disabled. Create, replace, move, delete, terminal
  execution and remote transport remain separate, gated phases.

## Tests

Windows CI integration tests cover exact stage cleanup, unrelated-target
preservation, stage-name substitution, READY publication reconciliation,
READY content mismatch, changed parent identity, access-denied lookup, injected
delete failure, hard-link alias rejection, and preservation of legitimately
edited PUBLISHED files. Ubuntu skips the Windows-native integration tests.
