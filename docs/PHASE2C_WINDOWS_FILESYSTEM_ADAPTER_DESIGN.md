# Phase 2C — Windows handle-relative filesystem adapter design

## Status

Design checkpoint only. This document does not implement filesystem writes, enable mutation tools, or claim that Windows commit races have been eliminated.

The existing portable fingerprint and pre-commit services remain read-only. PR #11 consumes a bound approval only after revalidating the server-owned request context, workspace grant, policy version, and resource fingerprint. That operation is not a filesystem commit.

## Decision summary

The first Windows adapter should use a narrow native-handle layer rather than extend path-string checks:

- Use a verified workspace-root directory handle as the trust anchor.
- Resolve each relative path component separately, opening the next component relative to the already-held parent directory handle.
- Use NtCreateFile with OBJECT_ATTRIBUTES.RootDirectory for relative opens. Microsoft documents that a non-NULL RootDirectory makes ObjectName relative to that directory handle.
- For every component open, use FILE_OPEN_REPARSE_POINT; require directory semantics for intermediate components and inspect the opened handle for reparse attributes/tags before continuing.
- Identify objects from handles (volume serial + file ID), not path strings. Read FileStandardInfo to validate type, size and link count; reject hard-linked regular files when link count is not exactly one.
- Keep all directory handles alive through the operation. Do not reconstruct a full path and reopen it for the commit.
- Create new files exclusively with FILE_CREATE; never use create-always/truncate semantics.
- Use a same-directory staging file for replacement. Flush staged file data before attempting the namespace commit.
- Use SetFileInformationByHandle with a relative FILE_RENAME_INFO/Ex target rooted at the held parent handle only after the exact commit algorithm is proven by Windows integration tests.
- Restrict the first supported filesystem profile to local fixed NTFS volumes. Reject UNC/network paths, mapped network drives, removable media, cloud-sync/reparse-backed roots, and unknown filesystem types until explicitly tested.

The design intentionally does not yet choose a race-safe replacement-target locking strategy. The obvious options have materially different sharing, oplock, and rename behavior; this must be established by a small Windows-native spike before an implementation PR.

## Why native relative opens

The current ResourceFingerprintService checks path components using Path.lstat(), then opens the final target by path. It compares file identity before and after reading, but the parent chain can still be substituted between path operations. That is an acknowledged limitation, not a suitable write boundary.

Microsoft's user-mode NtCreateFile documentation describes OBJECT_ATTRIBUTES.RootDirectory as a directory handle and ObjectName as a name relative to that directory when the handle is non-NULL. It also documents FILE_OPEN_REPARSE_POINT as bypassing normal reparse processing for the opened final component. The adapter should therefore open one component at a time, rather than pass a multi-component untrusted path to one call.

A component-walk must:
1. Open the configured workspace root once, with directory and open-reparse-point semantics.
2. Capture and validate its volume/file identity and directory/reparse attributes.
3. For each parent component, call the relative-open primitive using the current held directory handle and exactly one validated component name.
4. Open the component itself as a reparse point (do not follow it), then reject it if it is a reparse point or not a directory.
5. Retain the new directory handle and close the previous handle only when no later operation needs it.
6. Open the leaf separately with the required leaf type and access; inspect the returned handle, not a second path lookup.
7. Treat unsupported status codes, filesystems, access patterns, and ambiguous metadata as deny.

This protects the component walk against an attacker swapping a previously checked parent path: subsequent resolution is relative to the already-open directory object. It does not protect against a malicious kernel/filesystem filter, compromised process, or every possible same-user attack.

## Windows API boundary

Implement the native calls in one private Windows-only module. No raw HANDLE, NTSTATUS, ctypes structure, or Win32 constant should leak into domain/application code.

Proposed internal abstractions:

- WindowsHandle: owns exactly one native handle; deterministic close; no implicit handle duplication.
- WindowsFileIdentity: volume serial, 128-bit file ID, file type/attributes, link count and size where applicable.
- WindowsDirectoryAnchor: a held, validated directory handle plus its identity and volume profile.
- WindowsResolvedParent: held parent-directory handle, validated leaf name, workspace identity and policy version.
- WindowsOpenedFile: held leaf handle and identity snapshot.
- WindowsFilesystemAdapter: narrow operations for open/inspect, exclusive create, stage, commit, and recovery; no arbitrary path API.

Native calls under consideration:
- NtCreateFile for root-handle-relative component opens and exclusive creation.
- GetFileInformationByHandleEx(FileAttributeTagInfo) to inspect reparse attributes/tags on the opened object.
- GetFileInformationByHandleEx(FileIdInfo) for volume serial and file ID.
- GetFileInformationByHandleEx(FileStandardInfo) for directory/regular-file status, allocation/EOF sizes and number of links.
- WriteFile and FlushFileBuffers for staged content.
- SetFileInformationByHandle(FileRenameInfoEx) for a relative rename using the destination parent handle, if the tested filesystem and exact flags support the required semantics.

All ctypes declarations need explicit argument and return types, pointer-width-safe HANDLE definitions, structure size/alignment assertions, NTSTATUS conversion, and guaranteed handle cleanup on every exception path. Do not rely on undocumented structure packing copied from a blog post.

## Path and object policy

- Accept only canonical workspace-relative components already validated by the application layer.
- Reject empty, dot, dot-dot, slash, backslash, colon/ADS, control, trailing-dot/space, reserved DOS device names, and names outside the supported NTFS component rules.
- Do not accept drive letters, device namespace paths, UNC paths, volume GUID paths, GLOBALROOT, or arbitrary NT object-manager paths from model input.
- Never traverse a reparse point. This includes symbolic links, junctions, mount points, cloud placeholders, and unknown reparse tags.
- Reject non-regular leaf objects for file operations.
- Reject files with link count other than one for the initial release.
- Compare the volume/file ID from the opened handle to the identity captured in the prepared preview. A path string match is not identity.
- Verify every parent handle remains on the expected volume and within the held workspace-root object chain.
- Do not infer that a path is safe merely because GetFinalPathNameByHandle returns a path string under the configured root.
- Do not support cross-volume move/rename in the first increment.
- If the root itself is renamed or its configured path changes, the held root handle remains the identity anchor for the in-flight request; a new request must resolve the configured root afresh and compare its registered identity.

## Create operation candidate

Create is the first operation suitable for a narrow implementation spike:

1. Validate approval, policy, fingerprint and exact prepared arguments in the application layer.
2. Reopen the workspace root and resolve the parent by component-wise relative handles.
3. Compare root and parent identities to the prepared resource snapshot.
4. Create the leaf with exclusive FILE_CREATE disposition relative to the held parent handle. If any object already exists, fail without overwriting it.
5. Write the exact approved UTF-8 bytes through the returned handle.
6. Flush the file handle; inspect the resulting file identity and content hash.
7. Return success only after verifying the final leaf name resolves to the same file ID through the held parent handle.
8. On any failure before successful publication, remove only the exact staged/created object by handle, if that cleanup can be proven safe; otherwise retain a recovery record and fail closed.

The exact NT access mask, share mode, create options, security descriptor inheritance, and post-create cleanup semantics must be validated in the native spike. Do not use CREATE_ALWAYS, TRUNCATE_EXISTING, or an unguarded path-based open().

## Replace operation: unresolved security gate

A staged replacement file is straightforward to create in the target's parent directory. The difficult part is atomically replacing the exact approved target without allowing another process to substitute a different object between validation and rename.

A path-based call such as os.replace, MoveFileExW, or ReplaceFileW is not accepted as the security boundary by itself. A preflight file-ID check followed by a path-based rename still has a race.

The spike must compare and test at least:
- Opening the destination with carefully selected DELETE/read-attribute access and share flags, then renaming the stage over it.
- Whether existing read/write/delete handles cause a safe fail-closed sharing violation.
- Whether a handle-based oplock can detect/block competing opens and writes through the complete validation-to-rename interval, including break notification and cancellation paths.
- FileRenameInfoEx with FILE_RENAME_REPLACE_IF_EXISTS, without POSIX semantics, using a held destination parent handle.
- Whether the target's exact file ID is pinned until replacement, and whether a swapped target can ever be replaced.
- Behavior with read-only files, ACL denial, antivirus/indexer handles, open editor handles, and concurrent writers.

Do not use FILE_RENAME_POSIX_SEMANTICS as a shortcut. Microsoft documents special requirements for this flag, and allowing replacement despite existing handles would undermine a conservative target-pinning strategy. Do not fall back to a path-based operation when the handle-based path fails.

**Gate:** If the spike cannot demonstrate that the exact approved destination object is the one replaced, keep replace disabled. It is acceptable to ship create-only first and implement replace as a later PR.

## Atomicity, backups and crash model

Distinguish these guarantees in tests and documentation:

- **Process crash:** the process exits unexpectedly while Windows remains running.
- **OS crash/power loss:** the kernel or machine loses power during data or directory metadata updates.
- **Storage failure:** the device or filesystem reports write/flush errors or loses previously acknowledged writes.

A same-directory staged file plus a single tested rename can provide an atomic namespace transition on the supported filesystem, but that alone does not prove power-loss durability of the directory entry. FlushFileBuffers documents flushing buffered file data; do not claim it guarantees the replacement name binding survives power loss.

For the first implementation:
- Flush staged file data before publication.
- Maintain a bounded transaction journal recording operation ID, target relative name, stage name, expected identities/hashes and transaction state; never store file contents or secrets.
- Use random, exclusive, reserved stage names that cannot collide with user files.
- On startup, reconcile orphan stage files and incomplete journal entries conservatively. Never replay a write merely because an approval was consumed.
- Preserve a recoverable copy of the old target before replace if the selected algorithm can do so without opening a race or exposing an intermediate missing/incorrect target.
- If backup preservation and atomic publication cannot both be guaranteed, do not enable replace.
- Report flush failures as failure; do not silently downgrade durability.
- Document the precise tested guarantee. Do not claim power-loss-safe durability unless a documented API contract and destructive crash/power-cut tests support it.

A journal is recovery metadata, not an authorization source. Consumed approvals are never replayable.

## Required Windows test matrix

Run on Windows 10/11 CI and, before enabling mutations, an interactive Windows desktop:

### Handle-relative resolution
- Normal nested directory and leaf.
- Symlink, junction, mount point and unknown reparse tag at every path component.
- Parent rename/replacement while resolution is in progress.
- Root rename/replacement and configured-root identity change.
- Case variants, Unicode normalization edge cases, trailing dots/spaces, reserved device names and ADS syntax.
- UNC, mapped network, removable, cloud-sync and unsupported filesystem roots rejected.
- Volume/file ID consistency and handle cleanup under injected exceptions.

### Create
- Exclusive create succeeds for an absent leaf.
- Existing file/directory/reparse object is never overwritten.
- Concurrent creator: exactly one wins; the other fails.
- Parent replaced after preview but before commit: operation fails.
- Parent name swapped after handle acquisition: operation remains anchored to the original held directory or fails closed.
- Write/flush/rename errors and process termination at every stage.
- Orphan stage/journal recovery; no replay after approval consumption.

### Replace spike
- Destination file ID changed after preview and after approval.
- Destination deleted/recreated or renamed during the commit window.
- Concurrent writer, deleter, renamer and hard-link creator.
- Existing handles with each relevant share-mode combination.
- Oplock grant, break, timeout, cancellation, disconnect and re-entrancy.
- Replacement of read-only, ACL-protected, open, indexed and antivirus-scanned files.
- Confirm exact old file ID is replaced, never an attacker-substituted target.
- Confirm no POSIX rename flags or path-based fallback are used.

### Crash and recovery
- Terminate process before/after stage creation, after each write, after flush, before/after rename and before journal cleanup.
- Verify target is always either the complete old content or complete new content; never partial.
- Verify recovery does not replay consumed approvals.
- Treat power-loss durability as unproven unless tested on actual supported storage configurations and backed by documented API guarantees.

## Implementation sequence after this design checkpoint

1. Build a small Windows-only native API spike with no MCP exposure and no production file writes.
2. Prove component-wise NtCreateFile opens, reparse rejection, file-ID capture, hard-link detection and deterministic handle cleanup.
3. Add adversarial race tests for directory substitution and reparse swaps.
4. Validate create-only staging/publication semantics and process-crash recovery.
5. Separately resolve the replace target-pinning/oplock algorithm. If unresolved, ship no replace support.
6. Only after the Windows desktop approval UI smoke test and all security gates pass, integrate the adapter with CommitValidationService.
7. Register one MCP mutation tool at a time, behind trusted approval; never expose delete in this increment.

## References

- Microsoft Learn — NtCreateFile: https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile
- Microsoft Learn — CreateFileW and FILE_FLAG_OPEN_REPARSE_POINT: https://learn.microsoft.com/en-us/windows/desktop/api/fileapi/nf-fileapi-createfilew
- Microsoft Learn — GetFileInformationByHandleEx: https://learn.microsoft.com/en-us/windows/desktop/api/winbase/nf-winbase-getfileinformationbyhandleex
- Microsoft Learn — SetFileInformationByHandle: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle
- Microsoft Learn — FILE_RENAME_INFO: https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info
- Microsoft Learn — FlushFileBuffers: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers
- Microsoft Learn — Flushing system-buffered I/O data: https://learn.microsoft.com/en-us/windows/win32/fileio/flushing-system-buffered-i-o-data

## Native API spike: current prototype boundary

The first read-only prototype is in `src/devbridge/windows_native_fs_spike.py`, with tests in `tests/test_windows_native_fs_spike.py`. It currently covers one-component relative directory opens, handle-derived 128-bit file identity, reparse-point rejection, ordinary-file rejection when a directory is expected, and deterministic handle closure. It is not imported by the MCP server and cannot create, replace, move, or delete files.

Important API compatibility clarification: the prototype deliberately omits `FILE_DIRECTORY_FILE` when combining `NtCreateFile` with `FILE_OPEN_REPARSE_POINT`. Microsoft documents a constrained compatibility list for `FILE_DIRECTORY_FILE` that does not include `FILE_OPEN_REPARSE_POINT`. Instead, the open is performed relative to the held parent handle with `FILE_OPEN_REPARSE_POINT`, then the returned handle is inspected using `FileAttributeTagInfo` and `FileStandardInfo`; non-directory and reparse-point objects are rejected. This behavior still requires Windows CI validation and is not a production guarantee.

Prototype limitations that remain open:
- Workspace-root opening uses `CreateFileW` on the configured absolute path. Only the final root component is opened with open-reparse-point semantics; ancestor components are not yet walked and pinned.
- Local fixed NTFS volume detection is not implemented yet.
- No full multi-component resolver object, race harness, hard-link policy check, transaction journal, create operation, replace operation, or recovery logic exists.
- Windows-only tests may skip symlink cases when the runner lacks the required privilege. A passing test suite must report these skips explicitly.
- No Windows desktop approval UI smoke test has been performed.

The prototype is an API experiment, not an adapter suitable for enabling mutations.


## Full workspace-root resolver increment

The read-only resolver in \`src/devbridge/windows_native_fs_resolver.py\` starts from the local drive root, checks the drive profile as fixed NTFS, and opens each configured workspace-root component relative to the preceding held directory handle. It retains the complete handle chain and verifies that each opened directory has the same volume serial as the drive-root handle.

The resolver rejects UNC/device and drive-relative paths, forward-slash aliases, empty components, traversal, ADS syntax, reserved DOS names, reparse points and non-directory components. Tests are in \`tests/test_windows_native_fs_resolver.py\`.

This is not yet the complete file resolver described above: it does not open leaf files, enforce regular-file hard-link policy, or provide a mutation-safe parent/leaf object. Volume profile inspection is path-based before the drive-root handle is opened; handle-chain volume consistency is checked afterward. Adversarial rename/reparse-swap race tests remain outstanding. The resolver is not wired into MCP and remains read-only.
