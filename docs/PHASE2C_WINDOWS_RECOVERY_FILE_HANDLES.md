# Windows handle-relative recovery file access

## Scope

This checkpoint adds a Windows-only primitive for opening an existing file
relative to an already-held WindowsDirectoryChain. It is a low-level building
block for the recovery planner; it is not a recovery executor.

## Open semantics

- Uses NtCreateFile with FILE_OPEN, FILE_OPEN_REPARSE_POINT, and
  FILE_NON_DIRECTORY_FILE; it never creates or follows a reparse point.
- The parent is the held directory HANDLE, not a reconstructed textual path.
- Requests FILE_SHARE_READ only. New write/delete opens are denied while the
  recovery HANDLE is held; incompatible pre-existing handles cause the open to
  fail and must be treated as an incomplete observation.
- None is returned only for STATUS_OBJECT_NAME_NOT_FOUND. Access denied,
  sharing violations, other NTSTATUS errors, and metadata failures are not
  interpreted as absence.
- Existing objects are checked for reparse attributes, directory type,
  delete-pending state, size limit, and single-link topology.

## Same-HANDLE content observation

read_digest() reads bounded content through the same HANDLE using explicit
NtReadFile offsets, computes SHA-256, and rechecks identity, size, and link
count before returning. The recovery classifier can compare this digest and
byte count with the approved journal record for READY-state reconciliation.

## Exact-stage cleanup

delete_access=True is reserved for the random stage file. The target should be
opened with delete_access=False. mark_delete(expected_identity) requires DELETE
access and compares the handle-derived identity immediately before calling
SetFileInformationByHandle(FileDispositionInfo). It refuses a mismatched
identity or a file with multiple hard links. The operation is by HANDLE; there
is no path-based delete API in this class.

The caller must close the handle and then perform a fresh handle-relative lookup
to confirm that the stage name is absent before changing the journal to ABORTED.
If that lookup is incomplete or another object now occupies the stage name,
the transaction must remain unresolved/manual-review.

## Validation and limitations

Windows-only integration tests cover same-HANDLE hashing and cleanup, missing
name classification, read-only target handles, hard-link rejection, and
textual parent-path substitution while the original parent HANDLE remains held.
Ubuntu CI skips the native Windows integration tests.

This primitive does not yet orchestrate CreateTransactionJournal or
classify_create_recovery, does not run automatically at startup, does not
consume approvals, and does not register an MCP tool. Windows state-directory
ACL provisioning, process-kill injection at every transition, and adversarial
hard-link race stress remain separate gates. No universal race-free or
power-loss durability claim is made.
