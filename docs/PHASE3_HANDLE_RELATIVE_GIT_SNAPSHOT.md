# Phase 3 — Handle-relative Git Metadata Snapshot Design

## Status

Prototype implemented in windows_git_snapshot_spike.py, but not integrated into MCP. The earlier Dulwich metadata spike remains non-MCP and path-based; this new wrapper copies only the required metadata through held Windows HANDLEs and points Dulwich at a private temporary snapshot.

## Prototype status

- Windows NTFS only; non-Windows fails closed.
- Copies HEAD, packed-refs, refs, and objects into a private temporary child of the protected state directory.
- Does not copy config, hooks, logs, index, .git/info, or objects/info.
- Rejects commondir, shallow, grafts, alternates, reparse points, hard-linked files, identity mismatches, and source-tree changes observed by re-enumeration.
- Holds source file handles until the snapshot has been revalidated; then locks snapshot files while Dulwich inspects them.
- Enforces 100,000 entries, 256 MiB per file, and 512 MiB total snapshot limits.
- This is not an atomic point-in-time snapshot. Re-enumeration detects observed entry/identity/size/link-count changes, but does not prove consistency against a hostile process that performs same-file, same-size in-place updates between enumeration and opening. Git's normal immutable-object and lockfile/rename patterns reduce this risk but are not a security guarantee.
- No Git MCP tool is registered; manual NTFS validation and adversarial CI are still required.

## Manual Windows NTFS smoke validation

A disposable validation script is provided at `scripts/manual_windows_git_snapshot_validation.py`. It refuses non-Windows, non-fixed, or non-NTFS volumes. It creates a temporary Git repository and private state directory under the selected validation root, verifies that only the intended metadata enters the snapshot, inspects the commit through Dulwich, checks that source metadata is unchanged, and confirms temporary state cleanup. It does not open or modify an existing repository.

From the repository root on the target Windows 10/11 machine:

```powershell
New-Item -ItemType Directory -Force C:\DevBridgeValidation
py -3.12 -m pip install -e ".[dev]"
py -3.12 scripts/manual_windows_git_snapshot_validation.py --ntfs-root C:\DevBridgeValidation
```

The command must print three `PASS` lines and exit with code 0. Run it only in a disposable validation directory on a local fixed NTFS volume. This smoke test supplements CI; it does not prove atomic snapshot consistency or universal filesystem compatibility.

## Problem

The current spike validates the .git tree with lstat/scandir and then lets Dulwich reopen files by pathname. A hostile concurrent workspace process can replace an entry between validation and Dulwich's open. The bounded scan is useful for static symlink/reparse-point detection but is not a race-free filesystem boundary.

## Proposed Windows-first solution

Do not let Dulwich read the live Workspace or live .git tree. Create a short-lived, private snapshot of only the Git metadata required for HEAD/branch/commit inspection, using the existing handle-relative Windows filesystem primitives. Then point the configless Dulwich reader at that private snapshot.

### Source access

1. Open and retain the authorized Workspace root with WindowsDirectoryChain.
2. Descend to .git by HANDLE-relative components; hold directory handles with delete sharing denied while snapshotting.
3. Enumerate each directory with list_directory_from_chain. Any unavailable, unsupported, symlink, junction, or reparse-point entry fails closed.
4. Open each regular file with WindowsOpenedFile.open_relative. It must be a single-link regular file, not a reparse point. The handle denies ordinary write/delete sharing.
5. Read through that same HANDLE in bounded 64 KiB chunks. Re-check identity and size before/after each read and discard bytes on a mismatch.
6. Never reconstruct and reopen a source path. The only source path components are names validated by the held parent HANDLE.

### File-reader extension

The existing WindowsOpenedFile API has a 1 MiB default cap. Preserve that default for all existing callers. Add an explicit per-open max_file_size only for the Git snapshot adapter, with a hard server maximum (proposed 256 MiB per file). read_at remains chunked at 64 KiB and checks offsets against the instance's cap. No caller may raise the cap above the hard maximum.

### Snapshot contents

Copy only the minimum metadata needed for the current read-only spike:

- .git/HEAD
- .git/packed-refs when present
- .git/refs/**
- .git/objects/** (loose objects and pack/index files)

Do not copy .git/config, hooks, logs, index, exclude files, or any user configuration. Reject .git/commondir, .git/objects/info/alternates, .git/info/grafts, and .git/shallow. Do not follow any symlink/reparse point. Do not copy unsupported file types.

Create the snapshot under the existing Windows private state directory with its protected DACL. Use a unique temporary child directory, ensure no user-controlled path components are used, and remove the snapshot in a finally path. The snapshot is not persistent application data.

Dulwich must continue to use the configless Repo subclass and must not load config stacks, porcelain commands, filters, hooks, or network APIs.

## Resource limits

Initial proposal:

| Resource | Limit |
|---|---:|
| Metadata entries | 100,000 |
| Single source file | 256 MiB |
| Total snapshot bytes | 512 MiB |
| Read chunk | 64 KiB |
| Snapshot lifetime | one request |
| Snapshot wall time | 30 seconds |

All limits are server-owned. Any limit breach fails closed; partial snapshots are never passed to Dulwich.

## Platform scope

The first implementation is Windows NTFS only because the existing handle-relative directory/file APIs are Windows-specific. Non-Windows hosts must return an explicit unsupported result and must not fall back to path-based copying. A Linux implementation may be added later using directory file descriptors, openat, O_NOFOLLOW, and equivalent identity checks, with its own adversarial tests.

## Required tests

- Swap a directory entry after enumeration but before opening; the opened handle must remain bound to the originally validated parent and reject reparse points.
- Rename/delete a pinned .git directory while its chain is held; ordinary operations must be denied.
- Attempt to write/delete a source file while its read handle is held; incompatible opens must fail.
- Reject hard-linked files, symlinks, junctions, reparse points, devices, and unsupported entries.
- Reject .git gitfile, commondir, alternates, grafts, shallow metadata, and path escapes.
- Reject per-file and total snapshot size limits; never pass partial data to Dulwich.
- Verify source .git files are unchanged after snapshot and inspection.
- Verify private snapshot cleanup on success, exceptions, cancellation, and limit failures.
- Verify malicious config includes, filters, hooks, pagers, credential helpers, and external diff settings are neither read nor executed.
- Windows CI plus manual NTFS validation; Ubuntu must prove the Windows-only path fails closed.

## Acceptance gate

Only after the snapshot copier passes all adversarial tests may the metadata reader be switched from live path-based Dulwich access to snapshot-only access. Git MCP tools remain unregistered until this gate passes. Status and diff are a separate later milestone.
