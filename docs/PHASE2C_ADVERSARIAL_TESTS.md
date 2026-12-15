# Phase 2C — Adversarial handle regression tests

## Scope

This checkpoint adds Windows-only regression tests. It changes no production code and
does not enable file mutation, approval consumption, process execution, or remote
transport.

## Directory-listing path substitution

The test opens a workspace and descends to a directory through held handles. It then
replaces the directory's textual path after the native directory query has returned
names but before child entries are opened and classified. The listing must continue to
resolve children relative to the already-held parent HANDLE and must not expose the
replacement directory's decoy entry. Repeated listings verify the same invariant after
the path has been replaced.

This is a deterministic adversarial regression test, not a randomized scheduler stress
test and not proof against every NTFS or kernel-level race.

## Hard-link topology change

The test attempts to create a hard-link alias while a read-only file HANDLE is held.
Two safe outcomes are accepted:

- NTFS sharing semantics deny the namespace operation; the held file metadata remains
  unchanged.
- The operation succeeds; the held-handle metadata recheck must detect the changed
  link count, and a subsequent open through the workspace reader must reject the
  hard-linked file.

The test does not claim that all hard-link creation paths or filesystem filter behavior
are covered. The initial policy remains to reject regular files whose link count is not
exactly one.

## Remaining validation gates

- Randomized/concurrent race stress across parent and leaf substitutions.
- Additional hard-link topology and aliasing tests under concurrent operations.
- Interactive Windows desktop smoke testing of the trusted approval UI.
- A separately designed and validated mutation commit adapter.

No mutation tool may be registered based on these tests.


## CI result

The PR workflow completed successfully for both jobs:

- Windows: 237 passed, 1 skipped.
- Ubuntu: 205 passed, 33 skipped (the Windows-native integration tests are skipped).

These results validate the automated test suite on the hosted runners only. They do not replace
interactive Windows desktop approval-UI validation or broader randomized race testing.
