# Phase 2C — Preview and resource fingerprint services

## Status

Implemented as a read-only application-layer increment on branch
`feat/phase-2c-preview-fingerprints`. This work does not enable file mutation or
register new MCP tools. It is not a filesystem commit-time race defense.

## Delivered

- `ResourceFingerprintService` inspects an existing regular text file or an absent
  destination inside a registered workspace.
- Fingerprints include the workspace policy version, workspace-root identity,
  parent-directory identities/metadata, target existence/type/metadata, and file
  content SHA-256 when present.
- Symbolic links, reparse points, unsupported objects, files with multiple hard links,
  invalid UTF-8, NUL/binary content, oversized resources, unsafe relative paths, and
  control characters in path components are rejected.
- `FilePreviewService` creates bounded unified previews for create and replace only.
  The service never writes to disk and never invokes approval UI.
- `PreparedFileOperation` keeps canonical approval arguments as immutable JSON text
  and returns a fresh object to the caller.
- `ApprovalService.request_prepared` accepts only a prepared operation, checks the
  workspace binding, and derives the UI presentation and approval record from it.
- `ApprovalContext.from_local_request` resolves client/session values from the active
  server-owned local STDIO identity context.

## Explicit limits

- Proposed content is currently capped at 8 KiB and previews at 8 Ki characters to fit
  the existing approval-store and JSON-escaped UI-frame limits. Raising these limits
  requires a coordinated storage and UI protocol change.
- Preview fingerprints detect observed state changes; they do not make later writes
  race-free. Portable path checks still have TOCTOU limitations, especially on
  Windows, and the Windows handle-relative mutation adapter remains unimplemented.
- The preview services are not wired into the MCP server. No create, replace, move,
  delete, process, or shell tool is exposed.
- The trusted Windows UI has not been manually exercised on an interactive Windows
  desktop. No mutation can be enabled until that prerequisite and the remaining
  filesystem/atomicity requirements are satisfied.

## Validation expected

CI must run the complete existing suite plus the new fingerprint, preview, and
approval-service tests on Ubuntu and Windows. No test result is claimed by this
document before the workflow completes.
