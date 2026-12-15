# Windows Journalled Replace Adapter

## Status

A Windows-only native adapter now implements the approved full-text replacement path for one existing regular UTF-8 file. It is not yet registered with MCP. It must be called only after the server consumes a `file.replace` approval and creates a PREPARING journal record from the exact preview binding.

## Input binding

The adapter accepts only:
- Workspace root supplied by the server.
- Transaction ID from the server-owned replace journal.
- Replacement bytes retained by the server from the approved prepared preview.
- The server-owned `ReplaceTransactionJournal`.

It loads the target path, parent identity chain, original file identity, old/new digests and sizes, and unique stage/backup names from the journal. It does not accept paths or identities from the model at commit time.

## Native protocol

1. Open the workspace root and descend to the recorded parent through a held `WindowsDirectoryChain`; require exact equality with the journalled parent HANDLE identity chain.
2. Open the existing target relative to that parent HANDLE using no-follow semantics, DELETE access, and restrictive sharing. Reject reparse points, directories, delete-pending files, hard links, and old files larger than 1 MiB.
3. Read the original bytes from the same target HANDLE and verify original identity, old SHA-256, and byte length against the journal.
4. Create the unique stage name exclusively relative to the same parent HANDLE. Write only the approved bytes, flush, verify link count/size, and read back/hash from the same stage HANDLE.
5. Journal `STAGED` and `READY`.
6. Journal `BACKUP_PRESERVE_PENDING` **before** moving the original. Rename the exact original HANDLE to the unique backup name with handle-relative `ReplaceIfExists=FALSE`.
7. Verify the original HANDLE still identifies the exact old bytes at the backup name; journal `BACKUP_PRESERVED`.
8. Publish the staged HANDLE to the target name using the existing handle-relative no-replace rename. If an unrelated target appears during the gap, publication fails and does not overwrite it.
9. Close the stage HANDLE, reopen the target relative to the held parent, and verify exact staged identity, approved bytes, and digest. Verify the original backup HANDLE still contains the exact old bytes.
10. Journal `PUBLISHED`. The original backup is retained.

## Crash classification

The `BACKUP_PRESERVE_PENDING` state is written before the original rename so a crash on either side is distinguishable:
- Target is still the exact original and backup name is absent: remove the exact stage through a separately approved recovery action, then abort.
- Target is absent and backup is the exact original while the exact stage remains: separately approve journal reconciliation to `BACKUP_PRESERVED`; a later approval is required to clean the stage and another to restore the original.
- Any unrelated object, identity mismatch, or incomplete observation: manual review.

If the adapter fails after stage creation, it leaves a durable state for recovery. A failure before the stage identity can be journalled attempts to delete only the exact stage HANDLE; if that cleanup itself fails, the unjournalled high-entropy name requires manual review.

## Limits and non-claims

- New replacement bytes: maximum 8 KiB, matching the existing trusted approval preview limit.
- Original target: maximum 1 MiB.
- Windows local fixed-NTFS profile only; no ReFS, network shares, removable media, or other filesystems are claimed.
- This is backup-then-publish, not atomic replacement. The target name is absent between the original-to-backup and stage-to-target renames.
- No backup deletion or cleanup policy is implemented.
- No power-loss durability or universal Windows race-freedom claim is made.
- The recovery service exists but the adapter and recovery flow are not yet exposed through MCP.
