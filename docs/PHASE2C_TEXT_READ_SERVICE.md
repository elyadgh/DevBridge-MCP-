# Authorized UTF-8 text-read service

## Scope

The bounded application service is now wired to the existing MCP `read_text_file`
tool. The tool name, arguments (`workspace`, `path`), and successful result
shape (`workspace`, `path`, `size_bytes`, `content`) remain unchanged.

## Authorization order

1. The MCP adapter passes only the server-created process-local RequestContext.
2. The service validates that exact context through LocalIdentityProvider.
3. The service requires the exact FILE_READ grant for the named workspace.
4. Only after authorization does it resolve the registered workspace.
5. It reads bytes through the platform-specific reader.
6. It enforces the byte cap, strict UTF-8 decoding, NUL rejection, and decoded-character cap.
7. The adapter maps expected DomainError values to the established structured error result.

No filesystem operation occurs before authorization in the text-read service. MCP
arguments cannot supply or override the request identity or session.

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

The MCP adapter exposes only the existing read-only tool. No mutation, approval
consumption, remote transport, or arbitrary command execution is introduced.
Handle sharing denies ordinary new write/delete opens while a Windows read handle is
alive, but this does not prove an immutable filesystem snapshot against mapped
sections, filters, kernel components, or storage faults. The native adapter remains
experimental and requires manual Windows desktop validation before production use.
