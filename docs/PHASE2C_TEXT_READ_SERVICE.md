# Authorized UTF-8 text-read service

## Scope

This milestone adds an application service for bounded text reads. It is deliberately
not registered as an MCP tool. The existing MCP adapter remains unchanged until the
service and Windows handle-relative path have passed review.

## Authorization order

1. Validate the server-created process-local RequestContext through WorkspacePolicy.
2. Require the exact FILE_READ grant for the named workspace.
3. Resolve the registered workspace from the server-owned registry.
4. Read bytes through the platform-specific reader.
5. Enforce the byte cap, strict UTF-8 decoding, NUL rejection, and decoded-character cap.
6. Return only workspace name, relative path, byte count, and decoded text.

No filesystem operation occurs before authorization.

## Platform readers

- Windows: open the configured local NTFS workspace through the handle-relative
  WindowsDirectoryChain; open the leaf relative to the held parent handle; read from
  that same HANDLE using bounded NtReadFile calls. No path reopen occurs during reads.
- Non-Windows: use a bounded descriptor-based reader for CI and development. It rejects
  symlinks/reparse points, hard links, oversized files, and observed identity changes.
  This portable implementation is not a substitute for the Windows native adapter.

## Limits and decoding

- Maximum encoded file size: 1 MiB.
- Maximum native read chunk: 64 KiB.
- UTF-8 decoding is strict; replacement characters are never silently substituted.
- Invalid UTF-8 and NUL-containing content are rejected.
- The output character limit is independently enforced.
- A Windows short read relative to the size captured from the opened handle is rejected.

## Security boundary

The service is not exposed through MCP yet. No mutation, approval, remote transport,
or arbitrary command execution is introduced. Handle sharing denies ordinary new
write/delete opens while a Windows read handle is alive, but this does not prove an
immutable filesystem snapshot against mapped sections, filters, kernel components,
or storage faults. The native adapter remains experimental and requires manual
Windows desktop validation before production integration.
