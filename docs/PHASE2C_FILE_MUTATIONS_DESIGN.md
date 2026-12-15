# Phase 2C — Controlled file mutation design

## Status

Design checkpoint only. This document does not implement or enable any filesystem mutation.

Phase 2B is merged, and its post-merge GitHub Actions run passed on Ubuntu and Windows. The interactive Windows desktop smoke test is still a release prerequisite unless it has since been completed and recorded.

The current MCP server remains read-only. No mutation, delete, process, or shell tool may be registered until the prerequisites and acceptance criteria in this document are met.

## Goals

Introduce a narrow set of human-approved, workspace-scoped text-file operations while preserving the existing read-only tools and local STDIO behavior.

Initial operations, in separate implementation increments:

1. Create a new UTF-8 text file.
2. Replace/edit an existing UTF-8 text file.
3. Move/rename a file within the same configured workspace.

Deletion is a later, separately reviewed increment. Arbitrary shell/process execution is out of scope.

## Explicit non-goals

- No unrestricted filesystem access or paths outside configured workspaces.
- No binary-file writes, encoding guessing, recursive directory deletion, directory moves, or automatic parent-directory creation.
- No overwrite on create or move destination.
- No remote HTTP, Cloudflare, or multi-client credential system in this phase.
- No approval MCP tool and no model-controlled approval decision.
- No terminal, PowerShell, cmd.exe, or shell execution.

## Prerequisites — mutations remain disabled until all are satisfied

### P0. Verify the trusted approval UI on a real Windows desktop

Run `scripts/approval_ui_smoke_test.py` interactively on Windows 10/11 and verify:

- Explicit Approve records approval.
- Explicit Reject records rejection.
- Closing the window records rejection and never approval.
- Expiry prevents a late decision.
- UI launch failure, timeout, and malformed IPC fail closed.

Record the result in the implementation documentation. CI alone is not a substitute for a human desktop smoke test.

### P1. Supply trusted identity and workspace authorization

The current server has no server-managed client/session identity provider. Before a mutation request can be approved:

- Resolve client identity and session identity inside the server/application boundary.
- Never accept client ID, session ID, workspace grants, or approval identity from MCP tool arguments.
- For the first local STDIO release, define one explicit local-host trust context and a server-generated session identifier; do not describe it as multi-client isolation.
- Resolve the workspace grant from trusted server configuration before creating an approval.
- Revoke/invalidate pending approvals when the server session or workspace grant changes.

### P2. Build previews and resource fingerprints in trusted application code

The server, not the model or UI, must compute:

- Canonical workspace-relative source and destination paths.
- Exact operation arguments.
- A bounded preview/unified diff.
- A fingerprint for every relevant resource and parent directory state.
- Whether the destination exists and whether the operation overwrites anything.

The fingerprint must distinguish an absent destination from an existing file and must detect content replacement, target substitution, parent-directory substitution, and relevant permission/grant changes. A UI presentation is display-only; it cannot supply or modify the operation.

### P3. Close filesystem mutation race risks

The existing portable path implementation documents residual Windows TOCTOU and hard-link risks. A mutation implementation must not assume that preflight string/path checks alone are sufficient.

Before enabling writes, design and test a platform adapter that:

- Opens and validates path components without following symlinks/reparse points.
- Anchors operations to verified directory handles where supported.
- Revalidates object identity and workspace containment immediately before commit.
- Prevents path substitution between approval and execution.
- Defines a conservative hard-link policy and tests it.
- Fails closed on unsupported filesystem semantics.

If the required race-resistant behavior cannot be demonstrated on the supported Windows filesystems, keep mutation tools disabled rather than claiming complete protection.

## Operation contract

Every mutation follows this sequence:

1. Resolve trusted client/session identity and workspace grant.
2. Validate operation input and workspace-relative paths.
3. Inspect the current filesystem state without changing it.
4. Compute exact arguments, resource fingerprint, preview, and impact.
5. Persist a short-lived, single-use approval bound to identity, session, workspace, operation, exact arguments, and fingerprint.
6. Display the complete request in the trusted local UI.
7. Accept only an authenticated explicit user decision through the existing local IPC adapter.
8. Re-resolve authorization and recompute the resource fingerprint.
9. Atomically consume the exact approval.
10. Revalidate path/resource state at the filesystem commit boundary and perform the operation.
11. Record a bounded audit outcome without file contents, secrets, or untrusted raw paths.

Any mismatch, expiry, restart, cancellation, UI/IPC failure, permission change, or filesystem ambiguity means no mutation.

The approval decision authorizes one exact operation only. It is not a reusable permission.

## Initial operation semantics

### Create text file

- Target must not exist at preview time and must still be absent at commit time.
- Parent directory must already exist and be inside the authorized workspace.
- UTF-8 only; reject NUL/binary content and oversized payloads.
- Display the full bounded proposed content and exact target.
- Never silently overwrite an existing file.
- Use exclusive creation/staging semantics so a concurrent creator cannot be overwritten.

### Replace/edit text file

- Existing target must be a regular file, not a symlink, junction, reparse point, or unsupported object.
- Read and decode as UTF-8; reject binary/NUL and files over the documented limit.
- Preview must show the complete bounded diff and identify the old/new content hashes.
- Approval binds the exact old resource fingerprint and exact proposed new content.
- If the file changes after preview or approval, invalidate the approval and regenerate the preview.
- Preserve the old file if staging or commit fails.

### Move/rename file

- Source and destination must be inside the same authorized workspace.
- Initially support files only, not directories.
- Destination must not exist; no implicit overwrite.
- Approval displays both paths, source fingerprint, destination-parent state, and impact.
- Revalidate both source and destination immediately before the atomic same-volume move.
- Cross-volume moves are rejected in the first increment.

## Atomicity, recovery, and crash behavior

A successful API call must not leave a partially written target.

- Stage replacement content in a securely created temporary file on the same volume as the target.
- Flush staged data before commit; use platform-appropriate durability operations.
- Commit using an atomic platform operation with no-follow/no-overwrite semantics as appropriate.
- Keep a recoverable transaction record sufficient to distinguish not-started, staged, committed, and cleanup-pending states.
- On startup, reconcile interrupted transactions conservatively. Never replay an operation merely because an approval record exists.
- Do not silently discard the only recoverable copy of an overwritten file.
- Restrict temporary/backup/journal permissions and define cleanup/retention behavior.
- Test process termination at each transaction boundary.

The exact Windows implementation and backup layout must be selected during implementation design review, before coding. Do not assume `os.replace` alone solves no-overwrite, race, durability, or recovery requirements.

## Delete — separate later increment

Deletion is not part of the first create/edit/move implementation.

When introduced, it must require:

- A first approval displaying the exact target, object type, and impact.
- A second, distinct explicit confirmation that repeats the exact target and impact.
- Revalidation of the same object identity and fingerprint before deletion.
- No recursive directory deletion in the initial delete release.
- No wildcard, glob, or model-generated broad target.
- A recoverability/backup policy reviewed separately.

Closing either confirmation window, expiry, mismatch, or IPC failure means no deletion.

## MCP surface and error behavior

Do not register mutation tools until the entire trusted path is connected and tested. Tool arguments may describe the requested change, but must never carry trusted identity or approval decisions.

Expected safe outcomes include:

- Invalid path/input: reject without touching the filesystem.
- Workspace not granted: deny.
- Preview stale: invalidate approval and require a new preview.
- Approval rejected/expired/replayed: no operation.
- IPC or database unavailable/corrupt: fail closed.
- Commit conflict or unsupported filesystem behavior: no overwrite; return a bounded error.
- Partial transaction/recovery ambiguity: stop and preserve recovery artifacts for explicit repair.

Read-only MCP tools must remain available and behavior-compatible.

## Required tests

### Identity and authorization
- Client/session values cannot be supplied or spoofed through tool arguments.
- Missing identity or workspace grant denies the operation.
- Session restart/revocation invalidates pending approvals.

### Preview and binding
- Exact arguments and content are bound to approval.
- Changed file bytes, target identity, destination existence, parent identity, permissions, or workspace grant invalidate approval.
- A preview cannot be altered by the UI response.
- Oversized and binary content is rejected.

### Filesystem security
- Traversal, absolute paths, alternate separators, symlinks, junctions, reparse points, UNC paths, ADS, and unsupported object types are rejected.
- Parent and target substitution races are tested on Windows.
- Hard-link behavior is explicitly tested.
- Cross-workspace and cross-volume moves are rejected.
- Concurrent create/move attempts cannot overwrite another file.

### Approval and UI
- AI cannot approve its own request.
- Reject, close, timeout, expiry, replay, altered arguments, cross-session, and stale fingerprint all fail closed.
- A single approval is consumed at most once.
- No approval decision MCP tool is registered.

### Atomicity and recovery
- Failure before staging leaves the original target unchanged.
- Failure during staging leaves the original target unchanged.
- Crash before commit does not publish partial content.
- Crash after commit is detected and reconciled without replay.
- Backup/journal cleanup never removes the only recoverable copy.
- Tests cover concurrent readers/writers and Windows file-handle behavior.

## Implementation sequence

1. Complete and record the Phase 2B interactive Windows smoke test.
2. Resolve the local STDIO identity/session and workspace-grant design.
3. Implement and test the mutation-safe Windows filesystem adapter and race defenses.
4. Implement trusted preview/fingerprint generation.
5. Wire the internal ApprovalService to the trusted server-side request context; do not expose approval decisions to MCP.
6. Implement create-only as the first vertical slice, with no overwrite.
7. Add replace/edit with atomic staging and recovery.
8. Add same-workspace file move with no-overwrite semantics.
9. Perform a full security review and verify all acceptance tests before enabling the tools.
10. Design delete separately; do not bundle it into the first mutation release.

## Acceptance criteria

Phase 2C is not complete until:

- All prerequisites above are satisfied.
- Every mutation requires an exact, current, single-use trusted-user approval.
- No AI-controlled input can grant identity, workspace access, or approval.
- Stale or changed resources are rejected at commit time.
- No supported failure path silently corrupts or overwrites a file.
- Windows filesystem race and crash-recovery tests pass.
- The MCP read-only surface remains intact.
- Documentation reports verified platform support and residual risks accurately.
