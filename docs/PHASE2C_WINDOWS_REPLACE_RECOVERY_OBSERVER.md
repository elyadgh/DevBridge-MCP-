# Windows Replace Recovery Observer

## Status

This component observes a replacement transaction namespace through Windows file HANDLEs. It is read-only. It is not connected to MCP, the replacement commit service, an approval workflow, or a recovery executor.

## Observation protocol

The caller supplies a live `WindowsDirectoryChain` representing the exact target parent directory and a validated `ReplaceTransaction`.

The observer:
1. Captures the full parent HANDLE identity chain.
2. Opens target, stage and backup names relative to the final held parent HANDLE.
3. Uses no-follow reparse-point opens, requests read/attribute/DELETE access, and shares read only. This denies new write/delete/rename handles while the snapshot remains open.
4. Reads bounded regular-file contents through the same HANDLE and computes SHA-256. It also captures volume/file identity, link count, reparse status, directory status and delete-pending status.
5. Re-queries identity and metadata after reading to detect same-HANDLE changes.
6. Rechecks names that were initially absent. If an object appears or absence cannot be confirmed, the snapshot is INCOMPLETE.
7. Returns a snapshot that retains every observed file HANDLE until the caller closes it.

Only STATUS_OBJECT_NAME_NOT_FOUND is treated as confirmed absence. Access denied, sharing violations, other NTSTATUS failures, unsupported object types, or read errors produce an INCOMPLETE snapshot. The caller must pass that completeness value to the pure recovery classifier.

## Snapshot lifetime and race boundary

The snapshot pins each present file object and its current name by retaining a HANDLE that denies new delete sharing. The held parent directory chain must remain open for the entire observation and any subsequent reviewed operation.

The observer does not provide an atomic multi-name filesystem snapshot. A file can appear at a previously absent name after the final absence check. Therefore every future executor must use handle-relative no-replace operations and revalidate the exact held object immediately before acting. In particular, restoring the original backup must fail rather than overwrite a target that appeared after observation.

The observer does not itself delete, rename, restore, update the journal, or consume any approval. It does not close the caller-owned parent chain.

## Content limits

The observer hashes regular, single-link files up to 1 MiB. Larger files or files whose content cannot be safely read have no content digest in the observation; the classifier will require manual review. Reparse points, directories, delete-pending files and hard-linked files are surfaced as unsafe metadata rather than followed or read.

## Remaining gates

- Add adversarial Windows tests for sharing violations, reparse objects, and namespace changes around the second absence check.
- Design a separate explicit recovery authorization, distinct from the original replace approval.
- Implement a minimal executor that can only remove the exact stage HANDLE or restore the exact original backup to a confirmed-absent target using no-replace semantics.
- Add subprocess termination tests around each recovery action and journal transition.
- Keep MCP Replace and automatic startup recovery disabled until every gate passes.
