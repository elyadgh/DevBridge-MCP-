# Windows Workspace Working-Directory Pin Spike

## Status

This is an isolated helper for the Phase 3 process design. It is not connected to the process launcher, approval service, MCP tools, or server runtime.

## Behavior

- Accepts a configured absolute workspace root and a workspace-relative directory path.
- Rejects absolute paths, UNC/device paths, forward slashes, drive/ADS syntax, empty components, dot components, and ambiguous Windows names.
- Opens the workspace root using the existing Windows handle-relative resolver.
- Descends each requested component relative to the previous held directory HANDLE.
- Opens the directory chain with delete sharing denied and retains every HANDLE.
- Exposes the derived absolute current-directory path and the complete volume/file-ID identity chain.
- Allows the caller to compare the current chain to the identity captured during prepare; mismatch fails closed.
- Closing the pin releases all directory HANDLEs.

## Security boundary

The held HANDLE chain prevents ordinary rename/delete substitution while the pin is open on the supported local fixed-NTFS profile. The process API still accepts a path string for its current directory; the pin is intended to keep that path stable during launch and execution. This is not an OS sandbox and does not restrict what the child process can access.

## Tests

Windows-only tests cover:
- Workspace-relative path construction and identity chain capture.
- Rename denial while the chain is held and successful rename after close.
- Detection of a replacement directory at the same path through changed file identity.
- Rejection of traversal, absolute, and ambiguous paths.

## Not yet implemented

- No binding to the process approval record.
- No revalidation inside the process-launch spike.
- No MCP registration.
- No Linux implementation.
- No claim for network/removable filesystems or non-NTFS volumes.

The next integration must capture the identity chain during prepare, reopen and compare it at commit, then retain the pin until the entire Job Object is closed.
