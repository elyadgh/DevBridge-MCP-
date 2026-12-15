# Windows create-only staged publication — PR #25

## Status and scope

This is an isolated Windows-native filesystem adapter and test checkpoint. It is
not registered as an MCP tool, does not consume approvals, and is not connected
to CommitValidationService. Its presence does not enable file creation through
DevBridge. The existing MCP surface remains read/list only.

The adapter supports only the already-established local fixed-NTFS profile.
It does not implement replace, move, delete, a transaction journal, startup
recovery, or power-loss durability guarantees.

## Commit protocol implemented in this checkpoint

1. Accept only a canonical workspace-relative path using forward slashes and
   strict UTF-8 content within the existing 8 KiB approval-preview limit.
2. Open the configured workspace from the local drive root and resolve every
   parent component relative to its held parent HANDLE.
3. Open renameable directory components without FILE_SHARE_DELETE. This makes
   the operation fail closed when an incompatible delete/rename handle already
   exists and prevents ordinary namespace renames while those directory handles
   are held. The drive-volume root itself remains a stable anchor.
4. Compare the complete held volume-to-parent file-ID chain with the identities
   bound into the prepared create preview by PR #23.
5. Create a high-entropy same-directory staging name using NtCreateFile with
   FILE_CREATE. A name collision fails; no existing object is opened or
   truncated. The stage HANDLE requests read, write, attributes, delete and
   synchronous access, with read-only sharing while it is held.
6. Write the approved bytes through that HANDLE, require full forward progress,
   call FlushFileBuffers, inspect the handle-derived file identity/type/size/
   link count, and read the bytes back from the same HANDLE at explicit offsets.
7. Publish using NtSetInformationFile(FileRenameInformation) with the held
   parent directory HANDLE as RootDirectory and ReplaceIfExists=FALSE. The
   native status is checked directly; there is no path-based rename fallback.
   The equivalent Win32 SetFileInformationByHandle(FileRenameInfo) call returned
   ERROR_INVALID_PARAMETER (87) on the Windows CI runner with a non-null
   RootDirectory, so it is not used for this relative-handle operation.
8. Recheck metadata on the same HANDLE and reopen the final name relative to the
   same held parent HANDLE. The final name must resolve to the exact same volume
   and file ID, with one link, and no reparse-point or directory attributes.
9. On ordinary exceptions before the operation returns success, request deletion
   of the exact created object through its still-held HANDLE. Cleanup never uses
   a path string and cannot intentionally delete a substituted object.

The temporary stage is a random name in the target directory. Because the
verified final-name lookup needs a second read-only handle while the staging
HANDLE remains open, the stage currently permits read sharing but denies new
write/delete opens. A concurrent directory listing may briefly observe the
random stage name. This is an explicit limitation; stage-name filtering and
crash recovery must be implemented before MCP integration.

## Tests added

Windows-only integration tests cover:

- exclusive creation and exact published file identity;
- nested parent resolution;
- existing-target preservation;
- stale parent identity-chain rejection;
- write and flush error cleanup by HANDLE;
- target creation after preview (the no-replace publication must fail);
- denial of ordinary parent-directory rename while mutation anchors are held;
- parent-path substitution attempt while the adapter is running.

Portable parser tests cover canonical path acceptance and unsafe/ambiguous
component rejection. Ubuntu CI skips the Windows-native integration tests by
design; Windows CI is the runtime validation for the native calls.

## Explicitly not proven

- No process-crash journal or startup reconciliation exists yet. A forced process
  termination can leave a random stage file behind.
- FlushFileBuffers does not establish that the parent directory entry survives
  OS crash or power loss. No power-loss durability claim is made.
- This does not prove safety against a compromised process, kernel, filesystem
  filter, or every same-user attack.
- The native file handle's read sharing means another local process may read the
  random staging object while it is being written. It cannot use a new handle to
  write, rename, or delete that object while the stage HANDLE remains open.
- No authorization or trusted approval is executed by this adapter itself.
- No mutation tool is exposed to an MCP client.

## Next gates

1. Add a bounded recovery journal and startup orphan-stage reconciliation. Never
   replay an approval or redo a write during recovery.
2. Add process-interruption tests at each stage boundary and verify cleanup/
   recovery behavior.
3. Review the native calls and error handling on Windows 10/11, including
   sharing conflicts, ACL denial, and concurrent target creators.
4. Integrate the native adapter only behind CommitValidationService and a
   trusted approval request, then register exactly one create tool.
5. Keep replace, move, delete, process execution and remote access disabled.

