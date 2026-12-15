# Phase 2C — Windows handle-relative filesystem adapter design

## Status

Design and read-only resolver checkpoint. This document does not enable filesystem writes or claim that all local races have been eliminated.

## Implemented read-only components

- PR #13: isolated Windows native API spike for one-component relative directory opens, handle-derived file IDs, reparse rejection and deterministic handle closure.
- Resolver increment: starts at the local drive root, checks that the volume is fixed NTFS, then opens each configured workspace-root component relative to the previously held directory handle.
- The resolver retains every directory handle in the chain until the operation ends and verifies that each opened component remains on the same volume.
- The resolver rejects UNC/device paths, drive-relative paths, forward-slash aliases, empty components, traversal components, ADS syntax, reparse points and non-directory components.
- This code remains read-only, isolated from the MCP server and not wired to approvals or mutations.

## Explicit limitations

- Volume type/filesystem inspection is performed by drive path before the root handle is opened; the opened handle chain is then checked for a consistent volume serial. This is a conservative profile gate, not a proof against a compromised kernel or malicious filesystem filter.
- The configured path's components are pinned once opened. The implementation does not yet expose a leaf-file handle resolver, hard-link policy for regular files, or a mutation-safe parent/leaf commit object.
- Race tests for concurrent root/ancestor rename and reparse-point substitution are still required. A Windows CI pass is evidence for the tested cases only.
- No create, replace, move, delete, process, or shell operation is enabled.
- The interactive Windows approval UI smoke test remains outstanding.

## Next security gates

1. Add handle-relative leaf-file opening and inspect type, reparse attributes, link count, size and file identity from that same handle.
2. Add adversarial race tests for root/ancestor rename, replacement and reparse-point swaps.
3. Prove hard-link rejection for regular-file leaves.
4. Validate create-only staging/publication and crash recovery as a separate increment.
5. Resolve replacement-target pinning/oplock semantics independently. If the exact approved target cannot be proven stable, keep replace disabled.
6. Run the trusted approval UI smoke test on an interactive Windows desktop before any mutation tool is exposed.

## Native API references

- Microsoft Learn — NtCreateFile: https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile
- Microsoft Learn — CreateFileW: https://learn.microsoft.com/en-us/windows/desktop/api/fileapi/nf-fileapi-createfilew
- Microsoft Learn — GetFileInformationByHandleEx: https://learn.microsoft.com/en-us/windows/desktop/api/winbase/nf-winbase-getfileinformationbyhandleex
- Microsoft Learn — GetDriveTypeW: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew
- Microsoft Learn — GetVolumeInformationW: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw
