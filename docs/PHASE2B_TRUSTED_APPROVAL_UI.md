# Phase 2B — Trusted local approval UI and IPC design

## Status and scope

This document records the security architecture and implementation boundary for Phase 2B.

Implementation status on the current draft branch:
- The platform-independent decision protocol exists in `approval_protocol.py`.
- The Windows adapter and Tkinter child UI exist in `windows_approval_ipc.py` and `approval_ui.py`.
- An internal `ApprovalService` now persists a request and calls the trusted UI adapter. It is not wired into the MCP server or a server-managed identity provider.
- Windows integration tests cover the explicit DACL, remote-client rejection flag, real pipe connection, PID binding, and impersonated SID checks. GitHub Actions run `49431693377` passed: 82 tests on Windows; 79 passed and 3 Windows-only tests skipped on Ubuntu.
- No file mutation or process-execution tool exists. The MCP server remains read-only.
- No end-to-end interactive desktop approval has been verified yet.

Phase 2B must deliver a separately running, user-controlled approval surface. The AI client must not be able to approve its own request by calling an MCP tool, crafting a tool argument, replaying a message, or injecting instructions into workspace content.

## Chosen first-platform architecture

Windows 10/11 is the first supported approval-UI platform. Keep the approval service and message schema platform-neutral; isolate Windows IPC and UI process management behind adapters so a later Linux implementation can use a different local IPC mechanism.

Proposed components:

1. **Approval application service** — creates a pending request through `ApprovalStore`, binds it to server-resolved identity/session/workspace, and waits for a trusted decision. It is internal application code, never an MCP tool.
2. **Trusted UI launcher** — starts a dedicated UI child process for a specific pending request. The MCP server's STDIO streams must never be reused for UI communication.
3. **Windows named-pipe adapter** — creates a one-client, message-mode local named pipe. It must reject remote clients and use an explicit Windows security descriptor.
4. **Approval UI process** — displays a non-editable operation summary, target, exact arguments, preview/diff, impact, client/session/workspace identity, and expiry. The user must click Approve or Reject.
5. **Decision verifier** — accepts a decision only from the expected UI child process and only for the exact pending request. It then calls `ApprovalStore.decide()` internally.
6. **Audit path** — records the existing approval lifecycle metadata; never log file contents, credentials, or raw IPC authentication material.

The implementation uses a lightweight standard-library desktop UI (Tkinter) and a Windows-specific named-pipe adapter backed by pinned PyWin32 312 on Windows. Do not add a web server, browser UI, local TCP listener, or external cloud dependency for local approval.

## IPC authentication and process binding

The Windows adapter must enforce all of the following before accepting a decision:

- Create a cryptographically random pipe name per approval interaction; never use a predictable global pipe name.
- Create the pipe with an explicit DACL granting access only to the current interactive user's SID and SYSTEM. Do not rely on an undocumented/default DACL.
- Set `PIPE_REJECT_REMOTE_CLIENTS`; the pipe is local-only.
- Permit exactly one connection and one bounded decision message plus acknowledgement.
- Launch the UI as a dedicated child process and retain its process handle/PID.
- After connection, obtain the connecting process ID from the pipe handle and require an exact match with the still-running UI child PID. Do not trust a PID supplied in the JSON message.
- Read the first bounded message, then impersonate the pipe client and inspect its token; require the expected interactive user SID. The PID is checked before reading; the SID is checked after the first read because Windows impersonation uses the client context associated with the last pipe message read.
- Deliver the per-launch capability secret and request payload to the child over the child process's private stdin pipe, never in command-line arguments, environment variables, logs, or a workspace file.
- Use a fresh nonce and an HMAC-authenticated, bounded response. Bind the response to the request ID, nonce, decision, and protocol version. Compare MACs in constant time.
- Reject duplicate JSON keys, unknown fields, oversized frames, invalid UTF-8, malformed JSON, stale nonces, unexpected request IDs, and any second response.
- Close the pipe and expire the interaction on timeout, UI exit, server shutdown, or malformed input.

The child PID check is a key process-binding control, not a complete defense against malware already executing as the same Windows user. The UI must remain visibly user-driven; no hidden or background auto-approval path is allowed. Document this residual same-user compromise risk.

## UI requirements

The window must clearly show, without truncation or ambiguous abbreviations:

- Action name and whether it creates, overwrites, moves, or deletes.
- Workspace name and normalized relative target path.
- Exact operation arguments that affect the result.
- Current resource state/version and the expected fingerprint.
- Full preview or unified diff for text mutations; binary operations must be explicitly unsupported until a safe preview exists.
- Estimated impact, including whether an existing file is overwritten and whether parent directories are created.
- Requesting client and session labels resolved by the server, not supplied by the model.
- Expiry countdown and a clear expired state.

Buttons:
- **Approve this exact operation**
- **Reject**

No default focused approval button, keyboard shortcut that approves, auto-dismiss approval, or approval on window close. Closing the window means reject. The user must be able to inspect the complete diff before deciding. The UI must not render workspace-provided HTML or execute content; all strings are plain text.

For deletion, Phase 2C must use a separate confirmation step that repeats the exact target and impact. A generic Approve button is insufficient for delete.

## Trust boundaries and prohibited flows

Allowed:
- MCP request -> application service -> pending record -> trusted UI -> authenticated IPC decision -> exact `ApprovalStore.decide()` call.

Prohibited:
- MCP tool argument -> `ApprovalStore.decide()`.
- Workspace text, README, source comments, logs, or terminal output -> approval decision.
- AI-generated browser/HTTP request -> local approval endpoint.
- User-supplied client ID/session ID -> trusted identity.
- Reusing an old approval response for another request.
- Treating successful UI launch or IPC connection as approval.

No `approve_request`, `decide_approval`, `confirm_operation`, or equivalent MCP tool may be registered.

## Protocol outline

Use a versioned JSON envelope with strict schemas and a small maximum frame size (target 32 KiB; the actual diff may require a separately bounded payload or a UI-side preview fetch through a trusted local channel).

Conceptual response fields:
- `version`
- `request_id`
- `nonce`
- `decision` (`approve` or `reject`)
- `mac`

The server must compute the HMAC over a canonical representation of all decision fields except `mac`. The UI must not be allowed to change the operation, arguments, workspace, resource fingerprint, or preview; it returns only a decision for the already displayed request.

The request payload is server-generated from the persisted `ApprovalRecord` and a separately computed preview. Do not accept a replacement operation payload from the UI response.

## Failure behavior

Fail closed and leave the operation unexecuted if:
- Named-pipe creation, ACL configuration, user-SID verification, PID verification, or HMAC validation fails.
- The UI process cannot be started, exits, times out, or is closed.
- The approval record is no longer pending or has expired.
- Client/session/workspace authorization or resource fingerprint changes.
- The IPC payload is malformed, duplicated, oversized, replayed, or bound to another request.
- The approval database is unavailable or corrupt.

The operation executor must independently revalidate workspace authorization, path containment, and resource state immediately before any future mutation. A UI approval is not a substitute for those checks.

## Current implementation gaps

- `ApprovalService` is an internal application seam, not connected to MCP. There is still no server-managed client/session identity provider, and no MCP request can create or decide an approval.
- The caller must construct `ApprovalPresentation` from trusted server-side data. No file preview generator or resource-fingerprint calculator is wired yet.
- A manual Windows desktop smoke-test script is included at `scripts/approval_ui_smoke_test.py`. It opens a test-only dialog and performs no file/process operation, but it still needs to be run on a real interactive desktop. Windows CI does not click the Tkinter buttons.
- The remote-client test currently verifies that the created pipe mode includes `PIPE_REJECT_REMOTE_CLIENTS`; it is not a two-machine network integration test.
- Same-user malware with sufficient ability to inspect or tamper with the launched UI process remains outside this boundary's protection.

Keep the MCP server read-only and do not add mutations until these gaps and the tests below are closed.

## Required security tests before enabling mutations

### Protocol tests (platform-independent)
- Exact schema accepted; unknown/duplicate fields rejected.
- Invalid UTF-8, malformed JSON, duplicate JSON keys, oversized frames, and non-finite values rejected.
- HMAC mismatch, stale nonce, altered request ID, and replay rejected.
- Only approve/reject decisions accepted.
- UI response cannot alter operation arguments or resource fingerprint.
- Expired, rejected, consumed, or invalidated records cannot be approved.

### Windows integration tests
- Pipe DACL excludes unrelated users and grants only the intended SID plus SYSTEM.
- The pipe is created with `PIPE_REJECT_REMOTE_CLIENTS`; a two-machine remote-client rejection test remains desirable.
- A different same-user process cannot impersonate the launched UI PID.
- Wrong user SID and wrong PID are rejected even with a valid-looking message.
- UI child stdin is private; the capability secret is absent from argv, environment, logs, and workspace files.
- UI crash, server crash, timeout, pipe disconnect, and server restart fail closed.
- Concurrent or replayed responses cannot create a second decision.
- Closing the UI rejects rather than approves.
- No approval-related MCP tool is registered.

### End-to-end acceptance
- The user can see the exact operation and preview before approval.
- The user must make an explicit click to approve.
- Only the matching pending record transitions to approved.
- Any changed argument, target, identity, permission, or resource fingerprint invalidates the approval.
- No file mutation tool is enabled by Phase 2B alone.

## Dependency and implementation policy

Do not add a Windows IPC dependency until the exact API and supported Python 3.12 wheel are verified and the Windows integration tests are designed. Prefer a narrowly scoped Windows adapter over a generic socket abstraction. If PyWin32 is selected, pin a verified version and keep imports inside the Windows adapter so Linux CI can still import and test the platform-neutral application layer.

Do not claim Windows ACL, process-identity, or named-pipe guarantees based only on mocks. Those claims require real Windows CI integration tests. Until then, keep the feature disabled and the MCP server read-only.

## Implementation sequence

1. Implement and unit-test the versioned protocol and decision verifier.
2. Implement the Windows named-pipe adapter with explicit DACL, remote-client rejection, PID and SID verification.
3. Implement the Tkinter approval UI and dedicated child-process launcher.
4. Add negative Windows integration tests and run CI on Windows and Ubuntu.
5. Review the full diff and security boundaries.
6. Only after Phase 2B is merged should Phase 2C introduce narrowly scoped file operations.