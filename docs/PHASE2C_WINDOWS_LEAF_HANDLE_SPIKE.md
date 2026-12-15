# Phase 2C — Read-only handle-relative leaf-file spike

## Status

Experimental, Windows-only, read-only API spike. This change does not register MCP tools, integrate approval, or perform filesystem mutations.

## Implementation

`src/devbridge/windows_native_fs_leaf.py` adds:

- Strict parsing of workspace-relative Windows file paths; rejects rooted paths, forward slashes, empty components, trailing directory separators, traversal, ADS syntax and invalid components.
- Parent traversal by calling the existing held-handle directory chain's component-wise `descend` operation.
- Leaf opening with `NtCreateFile`, using the already-held parent directory handle as `OBJECT_ATTRIBUTES.RootDirectory`.
- `FILE_OPEN_REPARSE_POINT` so the leaf is opened without following its reparse behavior; the returned handle is inspected and reparse-point leaves are rejected.
- Handle-derived `FileIdInfo`, `FileStandardInfo` and `FileAttributeTagInfo` checks.
- Rejection of directories, delete-pending objects, and regular files whose observed hard-link count is not exactly one.
- Deterministic close semantics through `WindowsOpenedFile`.

The file handle is opened read-only (`FILE_READ_DATA | FILE_READ_ATTRIBUTES`) and no content-reading helper is exposed by this spike. The caller must retain the `WindowsDirectoryChain` for at least as long as the opened file handle.

## Security interpretation

The identity and link count are observations from the opened handle, not path-based lookups. Holding the leaf handle prevents a later path substitution from changing which object that handle refers to.

The hard-link check is a point-in-time policy check. It does not prevent another process with sufficient rights from changing link topology after inspection. Any future mutation boundary must revalidate object identity and link count at commit time using the same held object handle and a separately proven filesystem transaction algorithm.

The share mode currently allows read, write and delete sharing to avoid turning this read-only experiment into a system-wide file lock. This is not a locking strategy and must not be reused as proof that the file remained unchanged. A future reader that consumes content must define size limits, stable-read semantics, and before/after metadata checks.

The code currently uses private handle/structure internals from the isolated Windows native modules. Before production integration, consolidate these into a narrow internal handle API and add ABI/structure-size assertions for supported Windows architectures.

## Tests

`tests/test_windows_native_fs_leaf.py` covers:

- Relative path parser allow/deny cases.
- Nested regular-file open and handle-derived identity.
- Directory-as-leaf rejection.
- Hard-link rejection when the runner supports hard-link creation.
- Reparse-point leaf rejection (may skip if symlink privileges are unavailable).
- Deterministic file-handle closure.

Windows integration tests must execute on a Windows runner. Linux parser tests do not validate native Windows API behavior.

## Explicitly not implemented

- No file content read API.
- No race harness for parent replacement, leaf replacement, or hard-link topology changes.
- No security descriptor/ACL policy validation.
- No mutation, create, replace, move, delete, staging, journaling, or recovery.
- No MCP registration or approval-service integration.
- No manual Windows desktop approval UI smoke test.

The implementation is an isolated read-only spike, not a production filesystem adapter.