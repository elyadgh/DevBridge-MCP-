# Phase 2C — Pre-commit authorization revalidation

## Status

Implemented on \`feat/phase-2c-commit-validation\` as a platform-independent
application-layer gate. It does not execute filesystem operations and is not a
replacement for a race-resistant filesystem adapter.

## Behavior

- Requires the exact active server-owned local request context.
- Rechecks the current default-deny workspace policy for the exact create/replace
  operation.
- Compares the prepared operation's policy version with the currently loaded policy.
- Re-inspects the target and compares its current resource fingerprint with the
  preview-time fingerprint.
- Invalidates an approved request when authorization, policy, operation, or observed
  resource state has changed. Invalidation is bound to the exact requester/session/
  workspace and records only a closed reason code.
- Atomically consumes the single-use approval only after all current checks pass.
- Returns a consumed authorization object for a future filesystem adapter.
- Does not write, replace, move, or delete any file; does not register MCP tools.

## Important race boundary

This is a pre-commit authorization gate, not a race-free commit. A local process can
still change a path after this service checks it and before a future filesystem
operation. The filesystem adapter must independently validate and operate through
held directory/file handles, with platform-specific no-follow and reparse-point
controls, immediately around the actual commit. Until that adapter and its tests
exist, mutations remain disabled.

## Approval invalidation

The approval store supports invalidating an approved request only when the
client/session/workspace binding matches. Invalidation reasons are a closed set and
audit metadata contains no file content or path.

## Validation

CI must pass on Ubuntu and Windows. No test result is claimed by this document until
the workflow completes.
