# Windows private application-state directory

## Purpose

The create transaction journal must not be placed in a directory whose ACL is
inherited from an unknown or broadly writable parent. This adapter provisions
and verifies a private state directory before the journal is opened.

Production default:

`%LOCALAPPDATA%\\DevBridgeMCP\\create.sqlite3`

The helper is Windows-only and requires a local fixed NTFS volume.

## Creation and verification

- Resolve the current process user SID from its access token.
- Build an explicit security descriptor with the current user as owner.
- Create `DevBridgeMCP` relative to a held LocalAppData directory HANDLE using
  `NtCreateFile` and the supplied security descriptor.
- Apply a protected DACL containing exactly two full-control ACEs: current user
  and LocalSystem. Both ACEs inherit to child files and directories.
- Open the resulting directory without delete sharing and verify its owner,
  protected DACL, exact ACE count, masks, SIDs, and inheritance flags from the
  open HANDLE.
- Existing directories are never silently repaired. If the existing owner or
  DACL differs from the required profile, opening fails closed and the caller
  must resolve the directory explicitly.
- After SQLite creates the database, `verify_child_file` opens it relative to
  the held directory HANDLE, refuses reparse points, and verifies that the
  database inherited the expected user/SYSTEM ACL.
- `CreateTransactionJournal.from_private_state_directory` retains the
  directory guard for the journal lifetime. Calling `journal.close()` releases
  the HANDLE; further journal connections fail closed.

The directory HANDLE omits FILE_SHARE_DELETE, preventing its rename or removal
while the journal is active. The guard must remain open for the entire period
during which SQLite uses the database and its sidecar files.

## Failure behavior

- Missing LOCALAPPDATA, non-absolute paths, non-local/non-NTFS volumes, reparse
  points, unexpected owner, NULL/missing DACL, unprotected DACL, extra ACEs,
  unexpected masks/SIDs, or failed database-file verification stop journal use.
- Existing broad/inherited ACLs are rejected, not modified in place.
- The helper does not change the ACL of the user's LocalAppData directory.
- This does not protect against malicious code running as the same user,
  administrators, kernel components, filesystem filters, or offline disk access.

## Integration boundary

This adapter is not called automatically by the MCP server and does not enable
file creation by itself. The journal-aware adapter and CreateApplicationService now exist, including the
trusted approval and commit-validation orchestration. They are not yet wired into
server startup, per-workspace FILE_CREATE configuration, or MCP tools. A production create flow must use the guarded
factory and keep the journal guard alive until the service is shut down.
