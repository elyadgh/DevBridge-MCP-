# Journal-aware Windows create-only adapter

## Purpose

This adapter connects the held-HANDLE, same-volume, no-replace staging writer to
the durable create transaction journal and the explicit recovery executor. It
is still an internal application component; it is not registered as an MCP tool.

## Commit sequence

1. Read a server-created PREPARING journal record.
2. Verify the exact approved UTF-8 bytes against the journalled SHA-256 and size.
3. Open the workspace parent chain through held Windows directory HANDLEs and
   compare every parent identity with the identity chain captured in the preview.
4. Create the random stage name exclusively relative to the held parent HANDLE.
5. Inspect the empty stage HANDLE and persist STAGED with its exact file ID.
6. Write the approved bytes, flush them, verify size/link count, and read the
   bytes back through the same HANDLE.
7. Persist READY only when the read-back digest and byte count match the journal.
8. Publish with handle-relative no-replace rename, verify the same file identity
   at the target name, and persist PUBLISHED.

## Failure and recovery

On an exception, the adapter closes the stage HANDLE before invoking the explicit
recovery executor:

- STAGED/READY with the exact safe stage still present can be cleaned by that
  exact HANDLE and marked ABORTED.
- READY with the target already identifying the exact staged file and matching
  content is reconciled to PUBLISHED without replaying a write or rename.
- PUBLISHED remains published.
- PREPARING with an unknown stage identity, parent-chain changes, incomplete
  observations, or other ambiguous cases become RECOVERY_REQUIRED and require
  manual review.

The adapter never deletes a file by path and never overwrites an existing target.
A target collision causes cleanup of only the transaction's exact stage object.

## Boundary

- The journal must have been created before this adapter is called.
- Production Windows callers must construct the journal through
  CreateTransactionJournal.from_private_state_directory and keep its directory
  HANDLE guard alive.
- CreateApplicationService consumes the trusted approval and revalidates identity,
  policy, and resource fingerprint before invoking this adapter. The managed server
  runtime registers the prepare/commit MCP tools only for opted-in Windows workspaces.
- This adapter is not yet wired to an application service or MCP tool.
- Replace, move, delete, command execution, and remote transport remain disabled.
