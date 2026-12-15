# Create-only transaction journal — PR #27

## Status and scope

This checkpoint adds a bounded SQLite journal and a deterministic recovery
classification state machine. It does not modify the Windows filesystem adapter,
perform recovery actions, expose an MCP tool, or consume an approval. The
existing create adapter remains isolated and the MCP surface remains read/list
only.

## Journal protocol

Before a future adapter creates a staging object, it must persist a
`PREPARED` record containing the workspace name, exact parent HANDLE identity
chain, random staging name, final leaf name, and the approved content's SHA-256 digest and byte length (without storing the content).

After the adapter creates the stage and obtains its identity from the held
HANDLE, it may persist `STAGE_IDENTIFIED` with that exact identity. After the
same file object is published under the final name and verified, it may persist
`PUBLISHED` only when the identity exactly matches the staged identity.

On process startup, any nonterminal `PREPARED` or `STAGE_IDENTIFIED` record is
moved to `RECOVERY_REQUIRED`. The journal returns these records as recovery
candidates. It does not inspect, delete, rename, recreate, or otherwise mutate
filesystem objects.

## Fail-closed rules

- The journal has a maximum of 256 active/incomplete transactions and 4,096 lifetime records; it fails closed at either limit.
- Parent identity chains are bounded to 64 non-empty identity tokens.
- Approved content is strict UTF-8 text, contains no NUL, is capped at 8 KiB, and is bound by SHA-256 plus byte length.
- Staging names must match the DevBridge prefix and 128-bit lowercase-hex suffix.
- Target names must be a single safe Windows path component.
- State transitions are ordered and exact; replay, unknown IDs, and mismatched
  staged/published identities are rejected.
- SQLite errors, unsupported schema versions, corrupt records, and permission
  failures prevent journal use; callers must keep creation disabled.
- A recovery candidate is evidence for a later, separately reviewed native
  reconciliation adapter. It is not permission to delete a file by name.

## Crash-window interpretation

- Crash after `PREPARED` but before the stage exists: recovery sees intent only.
- Crash after stage creation but before `STAGE_IDENTIFIED`: recovery cannot
  safely infer the file identity; it must not delete by stage name.
- Crash after `STAGE_IDENTIFIED` but before publication: later recovery must
  verify the same parent chain and stage file identity before considering
  handle-relative cleanup.
- Crash after publication but before `PUBLISHED`: later recovery must compare
  the final-name identity with the recorded stage identity before classifying
  the operation as published.
- The journal never replays a write, consumes an approval, or infers success
  solely from a path name.

## Validation

The platform-independent tests cover ordered transitions, identity mismatch,
replay rejection, startup classification, terminal published records, unsafe
names, and bounded parent chains. Windows filesystem reconciliation remains a
separate gate and is not claimed by this PR.

## Next gates

1. Add native recovery inspection against held parent HANDLEs, with exact file-ID
   comparison and no path-based delete.
2. Add deterministic process-interruption tests around every journal/NTFS
   boundary.
3. Only after recovery behavior is proven, wire the create adapter through
   commit-time authorization and trusted human approval.
4. Keep replace, move, delete, process execution, and remote access disabled.
