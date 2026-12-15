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
uses SQLite transactions, BEGIN IMMEDIATE, synchronous=FULL, and a schema
version. Each state change and audit event is committed together.

## Journal limits and data handling

- At most 4,096 total records and 128 unresolved records.
- At most 8 KiB of approved file content, represented only by SHA-256 and byte count.
- At most 64 held-parent identity tokens per transaction.
- Canonical workspace-relative target path and random stage name are stored.
- Proposed file contents, client credentials, approval request tokens, and raw
  tool arguments are not stored.
- POSIX database-file permissions are set to 0600.
- WindowsPrivateStateDirectory provisions a protected DACL for the current user and
  LocalSystem under %LOCALAPPDATA% and retains a directory HANDLE without delete
  sharing. Production Windows callers must use
  CreateTransactionJournal.from_private_state_directory; the live create service
  does not use this factory yet.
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
No power-loss durability guarantee is made. The Windows private-state adapter, explicit recovery executor, and journal-aware
create adapter now exist. They are not yet connected to an application service,
trusted approval flow, commit-validation orchestration, or MCP mutation tool.

## Next gates

1. Add an application service that authorizes FILE_CREATE, generates the exact
   create preview, requests trusted human approval, and consumes the approval only
   after identity/policy/resource-fingerprint revalidation.
2. Create PREPARING records through the guarded private-state journal factory and
   invoke the journal-aware Windows create adapter only after approval consumption.
3. Add opt-in per-workspace create grants with default-deny behavior and tests for
   missing/foreign/replayed approvals.
4. Register narrowly scoped MCP preview/commit tools only after the application
   service is independently tested. Replace, move, delete, terminal execution,
   and remote access remain separate disabled phases.
