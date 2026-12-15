# Replace Recovery Classifier

## Status

The recovery classifier is a pure decision component. It does not connect to MCP or the application service and does not open paths or mutate files. A separate approval-bound Windows executor consumes its decisions, but is not yet exposed through MCP.

## Input contract

The caller must provide:
- A validated replacement journal record.
- The complete parent-directory identity chain observed from held directory HANDLEs.
- Target, stage and backup observations obtained from HANDLE-relative opens.
- An explicit completeness value.

A missing target/stage/backup observation means confirmed absence only when the caller marks the whole namespace observation COMPLETE. INCOMPLETE observations always require manual review.

Each file observation includes the exact volume/file identity, link count, reparse/directory/delete-pending flags, and (where needed) content SHA-256 and size. Path-based `stat()`, directory strings, or cached metadata are not valid evidence.

## Decisions

| Journal state | Verified namespace | Classifier decision |
|---|---|---|
| PREPARING | Original target and old content intact; stage/backup absent | ABORT_NO_STAGE |
| STAGED / READY | Original intact; exact journalled stage present; backup absent | REMOVE_EXACT_STAGE |
| BACKUP_PRESERVE_PENDING | Original target intact; exact stage present; backup absent | REMOVE_EXACT_STAGE |
| BACKUP_PRESERVE_PENDING | Target absent; exact original at backup; exact ready stage present | MARK_BACKUP_PRESERVED |
| BACKUP_PRESERVED | Exact original backup intact; target absent; exact stage remains | REMOVE_EXACT_STAGE first |
| BACKUP_PRESERVED | Exact original backup intact; target and stage absent | RESTORE_ORIGINAL_BACKUP |
| BACKUP_PRESERVED | Original target restored; exact stage remains; backup absent | REMOVE_EXACT_STAGE first |
| BACKUP_PRESERVED | Original target restored; backup and stage absent | MARK_RESTORED |
| STAGE_CLEANUP_PENDING | Exact stage remains | REMOVE_EXACT_STAGE |
| STAGE_CLEANUP_PENDING | Original target intact; stage absent; no backup | ABORT_NO_STAGE |
| STAGE_CLEANUP_PENDING | Original backup intact; target and stage absent | RESTORE_ORIGINAL_BACKUP |
| BACKUP_PRESERVED | Exact new target and exact original backup both verified | MARK_PUBLISHED |
| PUBLISHED | Exact new target and original backup verified; stage absent | KEEP_PUBLISHED |
| ABORTED / RESTORED | Original target intact; stage/backup absent | NO_ACTION |
| CLEANUP_PENDING / RECOVERY_REQUIRED | Any state | MANUAL_REVIEW |

The table is intentionally conservative. Missing expected identities, changed parent chains, content mismatches, unexpected names, hard links, reparse points, directories, delete-pending files, or incomplete observations result in MANUAL_REVIEW.

## Actions are not execution

- `REMOVE_EXACT_STAGE` means an external executor may consider deleting only the exact stage object through a held HANDLE after separate review.
- `RESTORE_ORIGINAL_BACKUP` means an external executor may consider renaming only the exact original backup to an absent target name, with explicit recovery authorization and a no-replace operation.
- `MARK_BACKUP_PRESERVED` is journal reconciliation only after the exact original has already moved to the recorded backup name; it does not rename or rewrite a file.
- `MARK_PUBLISHED` is journal reconciliation only; it does not rename or rewrite a file.
- `ABORT_NO_STAGE` is a journal-only abort after the external observer has proved the stage name absent and the original target unchanged.
- `KEEP_PUBLISHED` and `NO_ACTION` require no filesystem mutation.

No decision consumes the original file-replacement approval. Recovery authorization is a separate policy boundary; an approval-bound Windows executor and application service now exist, but MCP exposure remains disabled.

## Non-goals

The classifier does not prove that the caller's HANDLE observations are truthful; the future Windows observer must establish that contract. It does not implement crash recovery, cleanup, backup retention, automatic startup replay, or power-loss durability. A HANDLE-based executor now exists, but process-termination tests and application-service/MCP integration remain required before any recovery action is exposed.
