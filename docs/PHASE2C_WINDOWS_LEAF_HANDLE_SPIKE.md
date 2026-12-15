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
- Parent-directory path replacement after its directory handle has been retained; the opened object identity must remain the original one.
- Parent-directory replacement with a directory symlink after the parent handle is retained; the held handle must not be redirected.
- Leaf replacement with a file symlink after the workspace root handle is acquired; the reparse-point leaf must be rejected.

Windows integration tests must execute on a Windows runner. Linux parser tests do not validate native Windows API behavior. PR #15 CI completed successfully: Windows 184 passed; Ubuntu 168 passed and 16 Windows-only tests skipped. These results validate the current Windows runner cases, not a manual desktop test or a universal race-freedom guarantee.

## Explicitly not implemented

- No file content read API.
- No randomized scheduler-based race stress harness or hard-link topology race test. The added deterministic adversarial interleaving tests exercise parent-directory path replacement, parent reparse-point substitution, and leaf reparse-point substitution; they do not prove resistance to every possible concurrent filesystem race.
- No security descriptor/ACL policy validation.
- No mutation, create, replace, move, delete, staging, journaling, or recovery.
- No MCP registration or approval-service integration.
- No manual Windows desktop approval UI smoke test.

The implementation is an isolated read-only spike, not a production filesystem adapter.

## Bounded content-read increment

The leaf handle now exposes `read_at(offset, max_bytes)`, implemented with `NtReadFile` against the already-open file HANDLE and an explicit byte offset. It does not reopen the leaf by path and does not depend on a shared current-file-pointer position.

Policy enforced by the method:

- Maximum file size: 1 MiB, matching the existing application read limit.
- Maximum bytes in one native read: 64 KiB.
- Offset and requested range must remain within the 1 MiB policy window.
- Negative, non-integer and boolean offset/length values are rejected.
- EOF returns an empty byte string; short reads return only the bytes reported by the native I/O status block.
- Metadata/identity/link-count are rechecked before and after each read; any observed change discards the read result and fails closed.
- The leaf open now shares read access only. An incompatible pre-existing writer/deleter causes open failure, and ordinary new write/delete opens are denied while the read handle remains open.

This share-mode policy improves consistency for ordinary Win32 file opens but is not a snapshot guarantee. It does not prove immutability against every pre-existing mapped section, filesystem filter, kernel component, or storage fault. The API returns bytes only; strict UTF-8 decoding belongs in a higher application layer and is not wired to MCP.

PR #17 CI completed successfully: Windows / Python 3.12 reported 196 passed; Ubuntu reported 168 passed and 28 Windows-only skips. The Windows run validates the native `NtReadFile` call and ordinary sharing behavior on the hosted runner; Linux validates portable parsing only. This is not a manual desktop test or a universal snapshot guarantee. No content-read MCP tool, approval integration, or mutation is added.


## Shared native API and ABI validation

The native ctypes declarations now live in `devbridge.windows_native_api`. It owns the shared structure definitions, native function signatures, volume API signatures, handle-information queries, file-identity conversion, NTSTATUS constants, and Windows path-component validation. The directory resolver and leaf reader consume these named declarations rather than importing private ctypes structures from another module.

Before loading the native APIs, the module checks the expected sizes of `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, `FILE_ATTRIBUTE_TAG_INFO`, `FILE_STANDARD_INFO`, and `FILE_ID_INFO` for 32-bit or 64-bit Windows. A mismatch fails closed. This check is an ABI sanity guard, not proof that every Windows version/filesystem behavior is supported.

PR #18 is an internal refactor only. No MCP integration, UTF-8 decoding, approval integration, or mutation is added.
