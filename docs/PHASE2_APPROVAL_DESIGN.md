# Phase 2 — Approval foundation design

## Scope of this increment

This increment introduces only the persistent approval state machine and its tests.
It does **not** add file mutation tools, an approval MCP tool, a desktop/local approval UI,
process execution, multi-client authentication, or remote transport. The existing MCP
server remains read-only.

The Python `ApprovalStore.decide()` method is an internal integration seam for a future
trusted local approval adapter. It is not registered with MCP and must never be invoked
from AI-controlled arguments. This method alone is not an authentication boundary; the
trusted UI and its local IPC/authentication design must be implemented and reviewed
before approvals can authorize real operations.

## Approval binding

Every request stores and binds:

- Cryptographically random request ID (URL-safe token).
- Server-resolved client ID and session ID (not values trusted from tool arguments).
- Workspace and exact operation name.
- Canonical JSON operation arguments (64 KiB maximum).
- Resource fingerprint supplied by the application layer (for example, a content hash
  or version token).
- Creation time and a short TTL (1–600 seconds; default 120 seconds).

Argument canonicalization sorts object keys and uses compact UTF-8 JSON. Non-JSON values,
non-finite numbers, and oversized argument payloads are rejected.

## State machine

`pending -> approved | rejected | expired | invalidated`

`approved -> consumed | expired | invalidated`

Terminal states cannot transition again. Decisions are accepted only for pending requests.
Consumption uses a SQLite `BEGIN IMMEDIATE` transaction and a conditional state transition,
so concurrent consumers cannot both use the same approval.

Immediately before consumption, the application must recompute and compare the complete
binding: client, session, workspace, operation, canonical arguments, and resource
fingerprint. A mismatch invalidates the approval. The mutation adapter must independently
revalidate path authorization and resource state immediately before writing; consuming an
approval does not itself perform or authorize a filesystem write.

## Persistence and restart behavior

SQLite uses parameterized statements, a bounded busy timeout, and FULL synchronous writes.
Approval transitions and audit events are committed in the same transaction. Audit events
record lifecycle metadata only; operation argument contents and resource paths are not
copied into the audit table.

On every store initialization, all previously pending or approved requests are changed
to expired with reason `server_restart`. This is intentionally conservative: an approval
cannot survive a server restart or be replayed from a restored database. A corrupt or
unavailable database raises `ApprovalStoreError`; callers must fail closed and disable
approval-dependent operations.

On POSIX, the database file is restricted to owner read/write permissions (0600).
Windows ACL hardening, database encryption, retention policy, backup/restore, and
multi-process lifecycle coordination remain open hardening tasks.

## Security constraints not implemented yet

- No trusted local UI or authenticated approval IPC exists in this increment.
- No client identity/session provider exists yet; values passed to this store must come
  from a future server-managed identity layer, never model-controlled tool arguments.
- No create/edit/move/delete operation is exposed.
- No file preview/diff or resource-fingerprint calculator is wired to a mutation adapter.
- No approval can survive restart, but crash recovery during an actual filesystem write
  is not yet implemented because no mutation exists.
- No process or shell execution is implemented.

Do not describe this increment as a complete human approval system or as permission to
perform mutations. The next increment must implement the trusted local approval surface
and test its trust boundary before adding any file mutation tool. Deletion will require
a separate explicit confirmation step.
