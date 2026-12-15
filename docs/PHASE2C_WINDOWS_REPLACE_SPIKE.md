# Windows handle-relative replace spike

## Status

Historical prototype only. This spike is superseded by `PHASE2C_WINDOWS_JOURNALLED_REPLACE_ADAPTER.md`, which adds the journalled adapter and separate recovery path. This original spike remains disconnected from MCP and does not enable `file.replace`.

## Protocol under test

The spike uses the existing held-parent directory HANDLE chain and two handle-relative renames:

1. Open the existing target relative to the held parent HANDLE with no-follow semantics, read access, and DELETE access. The open denies new write/delete sharing. Reject reparse points, directories, delete-pending objects, hard links, and files larger than 1 MiB.
2. Read and hash the original through that same HANDLE.
3. Create a high-entropy staging file exclusively relative to the same parent HANDLE. Write approved bytes, flush, inspect identity/size/link count, and read back from the same HANDLE.
4. Rename the original target HANDLE to a high-entropy backup name using `NtSetInformationFile(FileRenameInformation)`, with `ReplaceIfExists=FALSE` and `RootDirectory` set to the held parent HANDLE.
5. Rename the staged file HANDLE to the original target name using the existing handle-relative no-replace publication primitive.
6. Reopen the target relative to the held parent and verify the exact staged identity and bytes. Verify the backup still refers to the exact original identity and bytes.

The backup is intentionally retained. This spike does not delete or clean up either backup or abandoned stage objects.

## Observed protocol property

This is a **backup-then-publish sequence, not an atomic replacement**. Between steps 4 and 5, the target name is absent. A concurrent observer can see that gap. If the process stops in that interval, the original remains under the backup name and the staged replacement remains under its stage name. The tests assert this state rather than hiding it.

If another object appears at the target name during the gap, the second rename must fail because replacement is disabled; the unrelated object is not overwritten. If the backup name is occupied, the first rename must fail and the original target must remain unchanged.

## Current test coverage

Windows-only tests cover:
- Successful publication and exact backup preservation.
- Simulated interruption after backup preservation.
- Backup-name collision.
- Target-name collision during the visibility gap.
- Rejection of hard-linked targets.

Ubuntu runs the portable suite and skips Windows-native integration tests.

## What this does not prove

- This spike itself has no journal or recovery integration; the separate journalled adapter and recovery executor are documented in `PHASE2C_WINDOWS_JOURNALLED_REPLACE_ADAPTER.md` and `PHASE2C_WINDOWS_REPLACE_RECOVERY_EXECUTOR.md`.
- No power-loss durability claim is made for the pair of namespace operations.
- The visible target-name gap is not eliminated.
- No support is claimed for ReFS, network shares, removable volumes, non-NTFS filesystems, or all Windows versions/configurations.
- GitHub Windows CI is not a substitute for manual validation on the supported desktop environment.
- The spike does not prove that every external actor or filesystem filter driver behaves identically.

## Next engineering gates

1. Verify Windows CI and inspect native API failures, not just portable tests.
2. Add process-termination tests around each namespace and journal transition.
3. Design a versioned replacement journal and explicit recovery classification. Recovery must restore only the exact original backup when the target name is absent; ambiguous names or identities require quarantine/manual review.
4. Prove recovery never overwrites or deletes an unrelated target, stage, or backup object.
5. Add MCP prepare/commit integration only after the native protocol and recovery model pass review.
6. Keep `file.replace` unavailable until all gates in `PHASE2C_REPLACE_DESIGN.md` pass.
