# Create transaction journal and recovery classifier

## Scope

This checkpoint adds a bounded SQLite journal and a pure recovery classifier for
the isolated Windows create-only adapter. It does **not** execute filesystem
operations, remove stage files, consume approvals, replay writes, or register an
MCP tool.

The journal records operation intent and verified milestones without storing
the proposed file contents or approval tokens.

## Durable states

| State | Meaning |
|---|---|
| PREPARING | Intent and exact parent identity chain are committed before creating the stage file. |
| STAGED | The randomly named stage file exists and its identity was read from the open file HANDLE and committed to the journal. |
| READY | A same-HANDLE read-back matched the approved SHA-256 and byte count after the file data flush. |
| PUBLISHED | The final target name was reopened relative to the held parent HANDLE and resolved to the exact staged file identity. |
| ABORTED | No stage was created, or the exact stage file was cleaned up and the target was verified not to be that file. |
| RECOVERY_REQUIRED | Evidence was incomplete or conflicting; automatic cleanup is prohibited. |

Allowed forward progression is PREPARING → STAGED → READY → PUBLISHED.
Abort and recovery-review transitions are explicit and conditional. The database
uses SQLite transactions, BEGIN IMMEDIATE, synchronous=FULL, and a schema. Windows volume serials are stored as prefixed 16-digit hexadecimal text so the full unsigned 64-bit identity range is preserved despite SQLite INTEGER being signed; legacy non-negative signed values remain readable.
version. Each state change and audit event is committed together.

## Journal limits and data handling

- At most 4,096 total records and 128 unresolved records.
- At most 8 KiB of approved file content, represented only by SHA-256 and byte count.
- At most 64 held-parent identity tokens per transaction.
- Canonical workspace-relative target path and random stage name are stored.
- Proposed file contents, client credentials, approval request tokens, and raw
  tool arguments are not stored.
- POSIX database-file permissions are set to 0600.
- The caller must provide a private application-state directory. Windows ACL
  provisioning is not part of this checkpoint; do not wire the journal into
  production create flows until Windows state-directory ACL handling is reviewed.
- Records are not automatically pruned. Capacity is fail-closed until a separately
  reviewed archive/retention workflow exists.

## Recovery classification

The classifier accepts observations that must be acquired through no-follow
file HANDLEs opened relative to the exact held parent HANDLE. The caller must pass
ObservationCompleteness.COMPLETE only after both stage and target lookups completed
successfully; an API error, access denial, or unknown status must be INCOMPLETE.
A missing name may be represented as None only after the native lookup authoritatively
confirmed absence. The classifier compares the
complete parent identity chain, the recorded stage file identity, and the
observed stage/target identities. For READY-state reconciliation, the observation must also include SHA-256 and byte length read from that same held file HANDLE; matching a file ID alone is insufficient after a process crash because the handle that prevented concurrent writes no longer exists.

- PREPARING requires manual review even when the stage name is absent, because
  no file identity was recorded and an orphan may have been moved to an unknown name.
- STAGED can be removed only when the stage name still identifies the exact
  recorded file object. If it is missing or changed, recovery requires review.
- READY with the target identifying the exact staged object can be marked
  published without replay. READY with the exact stage still present and no
  matching target can request cleanup by that exact file HANDLE.
- PUBLISHED is kept only while the target still resolves to the same file
  identity and the stage name is absent.
- Reparse points, directories, hard links, a changed parent chain, unexpected
  stage entries, missing objects, and ambiguous states all require manual review.

The planner returns a decision only. It does not perform cleanup. A future
recovery executor must use the exact HANDLE whose identity was verified, never
a path-based delete. If a stage file was moved to an unknown name, the journal
cannot safely locate or delete it; this checkpoint chooses manual review.

## Restart behavior and explicit non-claims

Opening the journal after a restart does not change transaction state, repeat a
write, complete a rename, or consume an approval. list_recovery_candidates
only reads bounded incomplete records.

A forced process termination between stage creation and identity persistence can
leave a stage with unknown identity. The classifier intentionally refuses to
delete it. A process termination after READY but before publication can be
reconciled only when the exact target or stage object can still be identified.

SQLite synchronous=FULL and the stage file's FlushFileBuffers do not establish
that a parent directory entry survives an operating-system crash or power loss.
No power-loss durability guarantee is made. This checkpoint does not yet include
the Windows recovery executor, process-kill injection tests at every transition,
Windows ACL provisioning, or MCP integration.

## Next gates

1. Implement a Windows-only recovery executor using held parent and file HANDLEs.
2. Add process-interruption tests around each journal and filesystem boundary.
3. Review Windows state-directory ACLs and journal access policy.
4. Integrate journal updates around the create-only adapter.
5. Only then connect exact create previews, trusted approval, commit validation,
   and one create-only MCP tool. Replace, move, delete, terminal execution, and
   remote access remain separate disabled phases.
