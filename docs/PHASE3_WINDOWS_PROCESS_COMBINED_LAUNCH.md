# Combined Windows Process Launch and Workspace CWD Spike

## Status

This milestone combines the previously isolated Windows launch, bounded stdio, and workspace working-directory pin primitives into one Windows-only experimental call. It is not registered as an MCP tool and is not connected to approval storage, workspace authorization grants, audit logging, or production configuration.

## Combined execution path

1. Validate the executable argument and limits.
2. Open the configured executable using the existing pinned-executable helper; reject reparse points, directories, hard-linked files, and files outside the configured size bound; capture its file identity and SHA-256.
3. Open the workspace root and requested working directory through the handle-relative NTFS resolver.
4. Compare the full held directory identity chain with the expected chain supplied by the caller. A mismatch fails before process creation.
5. Keep the entire directory HANDLE chain open while the process is created and runs. The path supplied as the process current directory is therefore anchored against ordinary rename/delete substitution for the duration.
6. Create the child suspended with a restricted inherited-handle list for stdin/stdout/stderr and a minimal server-owned environment.
7. Verify the created image against the pinned executable, assign the process to a Job Object, start concurrent bounded pipe readers, then resume the primary thread.
8. Close stdin in the parent so the child receives EOF. Enforce one combined stdout/stderr byte limit and wall-clock timeout.
9. On timeout, output overflow, pipe failure, or setup failure, terminate the Job Object. Closing the Job Object also terminates descendants and releases inherited pipe writers.
10. Wait for readers, close process/pipe/job handles, and release the executable and workspace directory pins.

The result includes the exit code, timeout/output-limit outcomes, captured stdout/stderr, executable identity/hash, canonical working directory, and directory identity chain.

## Tests added in this milestone

Windows-only tests cover:
- Actual child process current directory is the selected workspace-relative folder.
- The result reports the same working-directory identity chain that was approved by the caller.
- A replaced directory at the same textual path is rejected before process creation.
- Traversal and absolute working-directory inputs are rejected.
- The working-directory HANDLE chain prevents rename while the child is running and is retained until the process runner finishes.

Existing Windows tests continue to cover suspended image verification, restricted inherited handles, EOF on stdin, combined output cap, timeout, and descendant termination.

## Security boundary

This is still **not an OS sandbox**. A child process runs with the server account's privileges and may access files outside the selected workspace or use the network unless a separate OS policy prevents it. A pinned current directory does not confine file access.

The expected directory identity must come from a trusted prepare/approval record in a future integration. This spike accepts it as a function argument and therefore does not itself establish human approval. No process tool is exposed to MCP clients.

## Not yet implemented

- Trusted approval preview and one-time commit.
- Binding the tool registry, workspace grant, executable identity/hash, exact argument vector, environment profile, timeout/output limits, and directory identity to the approval record.
- Per-workspace and server-wide concurrency control.
- Durable audit records and secret redaction.
- Explicit cancellation/shutdown orchestration and randomized stress tests.
- Manual validation on a real supported Windows desktop.

Do not enable arbitrary commands, shell interpreters, or MCP process tools based on this spike alone.
