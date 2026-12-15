# Windows create recovery process-interruption tests

## Scope

This checkpoint uses a separate Python process and `os._exit` to terminate at
specific create-transaction boundaries. It is test-only: no production startup
hook, automatic recovery, MCP mutation tool, or approval integration is added.

The worker uses a temporary local NTFS workspace and a temporary SQLite journal.
The parent test process then explicitly invokes
`WindowsCreateRecoveryExecutor.recover` against that persisted journal.

## Crash windows exercised

| Crash point | Persisted state | Expected recovery |
|---|---|---|
| After PREPARING is committed, before a stage exists | PREPARING | Manual review; do not infer absence from an unrecorded identity |
| After stage creation/write, before stage identity is recorded | PREPARING | Manual review; preserve the unknown stage object |
| After exact stage identity is recorded | STAGED | Remove only the exact stage HANDLE; mark ABORTED |
| After same-HANDLE read-back and READY commit | READY | Verify content and remove only the exact stage HANDLE; mark ABORTED |
| After no-replace rename, before PUBLISHED commit | READY | Verify target file ID and content; mark PUBLISHED without replaying write/rename |
| After PUBLISHED commit | PUBLISHED | Keep the published target; do not rewrite it |
| After exact stage deletion, before ABORTED commit | STAGED | Manual review; stage absence alone cannot distinguish deletion from an external move |

The final case is deliberately conservative. A future journal protocol may add
an explicit cleanup-intent state if stronger automatic reconciliation is
required. This checkpoint does not infer success from a missing stage name.

## Test mechanics

The worker persists its transaction ID and random stage name to a separate
metadata file, flushes that metadata, and then exits with a known code at the
requested crash point. The parent process verifies the exit code, reopens the
journal, and invokes recovery explicitly.

The tests are Windows-only and are skipped on Ubuntu. They validate process
termination and subsequent recovery on the CI Windows runner; they do not
simulate power loss, kernel failure, storage-controller cache loss, or every
possible NTFS crash-consistency behavior.

## Security boundary

- No production code path starts recovery automatically.
- No MCP create tool is registered.
- The worker is test-only and uses a temporary workspace.
- Unknown identities and ambiguous crash windows require manual review.
- Replace, move, delete, terminal execution, and remote transport remain disabled.
- The Windows private-state ACL adapter and journal-aware create adapter now exist.
  The application service must use CreateTransactionJournal.from_private_state_directory
  and keep the HANDLE guard alive through SQLite use.
