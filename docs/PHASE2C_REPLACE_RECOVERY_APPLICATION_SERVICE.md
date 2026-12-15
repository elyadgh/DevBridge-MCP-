# Replace Recovery Application Service

## Status

The application service coordinates the trusted recovery approval lifecycle. It is not yet registered with the MCP server in this phase. The Windows executor is called only after a fresh commit-time observation and one-time approval consumption.

## Prepare

`prepare_and_request_approval(request_context, transaction_id)`:
1. Requires an active server-owned request context.
2. Loads the transaction from the replace journal; the model cannot supply file identities or choose a recovery action.
3. Requires both `file.replace` and `file.recover` workspace grants.
4. Opens the registered workspace root and resolves the recorded parent path through a held Windows directory HANDLE chain.
5. Observes target/stage/backup through the Windows recovery observer and derives the action from the pure classifier.
6. Returns a no-approval result for `NO_ACTION`, `KEEP_PUBLISHED`, or `MANUAL_REVIEW`.
7. For executable actions, binds a trusted UI request to transaction ID, workspace, relative/parent paths, target/stage/backup names, journal state, policy version, parent HANDLE identity chain, file identities, old/new hashes and sizes, and complete observations.
8. Stores only approved requests in a bounded, server-memory pending map.

No file or journal mutation occurs during prepare.

## Commit

`commit_approved(request_context, request_id)`:
1. Requires the same active client and session that requested approval.
2. Removes the pending in-memory capability before proceeding, making it one-use.
3. Rechecks workspace registration, both policy grants, and the exact policy version.
4. Reloads the journal and requires exact record equality with the prepared record.
5. Reopens the parent HANDLE chain and obtains a new namespace snapshot.
6. Re-runs the classifier and compares the complete approval arguments and resource fingerprint.
7. Invalidates the approved request if policy, journal, parent identity, file identity, metadata, or content changed.
8. Consumes the approval through `ApprovalStore.consume` and passes only the CONSUMED record to the Windows executor.
9. Returns the resulting durable journal state. If execution fails after consumption, the error includes the journal state for diagnosis; the approval is not reusable.

## Security properties

- The model supplies only a transaction ID and later an approval request ID.
- Recovery action, identities, names, digests and parent chain are loaded from the journal and fresh HANDLE observations.
- `file.recover` is a separate grant and approval operation from `file.replace`.
- A new approval is required for each recovery step, including stage cleanup followed by backup restoration.
- Approval is bound to the exact client, session, workspace, policy version, transaction state and resource snapshot.
- No startup replay, automatic recovery, or MCP tool registration is performed by this component.

## Remaining integration work

- Add server configuration support for both `file.replace` and `file.recover`.
- Register prepare/commit recovery MCP tools only after the normal Replace application flow is complete.
- Add end-to-end MCP tests using the real server and a test-only trusted approval transport.
- Add process termination tests around approval consumption, stage cleanup, backup restore, and journal reconciliation.
