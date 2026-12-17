# Phase 3 — Controlled Process Execution Design

## Status

The process-execution design has been implemented through PRs #48–#53: Windows native launch validation, bounded stdio, pinned workspace working directory, approval-bound process service, and opt-in MCP prepare/commit tools. `process.execute` must be explicitly granted per workspace and at least one operator-defined tool must exist. The server remains local STDIO. Read-only Git inspection is still unimplemented; manual validation on the target Windows desktop remains required.

## Goal

Allow a coding client to request bounded development tasks such as running tests, formatters, compilers, and selected Git inspection commands, while requiring a trusted human approval for every process launch.

The initial implementation is Windows-only. Linux support is deferred until its process containment and identity model are separately designed and tested.

## Non-goals

- No unrestricted shell, terminal, PowerShell, CMD, Bash, or command-string tool.
- No model-controlled executable path.
- No model-controlled environment variables.
- No interactive stdin, detached/background daemon, service installation, scheduled task, or persistent process.
- No automatic command approval, command batching, or approval of future commands.
- No remote execution or public listener.
- No claim that a process is sandboxed to the selected workspace.

## Critical security limitation: process privilege

A child process launched by DevBridge normally runs with the same Windows account privileges as the DevBridge server. A workspace working directory is **not** an operating-system sandbox. An approved Python script, test, build tool, or other executable may access other files and resources available to that account, and may use the network unless a separate OS policy blocks it.

The trusted approval UI must state this explicitly and show the exact executable, argument vector, workspace, working directory, timeout, and output limits. Do not describe process execution as workspace-confined. A future AppContainer, Windows Sandbox, or other OS-level isolation design would be a separate milestone.

## Proposed MCP surface

Use a two-step prepare/commit flow, matching the file mutation approval model:

- `prepare_process_run(workspace, tool, arguments, cwd)`: validates the configured tool identifier, argument vector, workspace grant, and working directory; resolves the configured executable; captures executable and directory identities; builds an exact preview; requests trusted approval.
- `commit_process_run(request_id)`: accepts only the one-time request ID. It revalidates the tool configuration, executable identity/hash, workspace authorization, policy version, working-directory identity chain, and exact approved arguments before consuming approval and launching the process.

The model must never submit a raw command string, executable path, environment block, process creation flags, output limit, or recovery/termination action.

### Tool registry

Executables are configured by the local operator in TOML under a named tool ID. Each entry contains an absolute local executable path and a server-owned execution policy. The tool registry is not mutable through MCP.

Initial registry requirements:

- Absolute executable path; no PATH lookup or implicit current-directory lookup.
- Reject UNC/network paths and observed symlinks, junctions, or reparse points.
- Resolve the executable identity and SHA-256 before approval and again immediately before launch.
- The configured executable path must be protected from untrusted modification. A changed identity/hash invalidates approval.
- No executable or script path is accepted directly from model arguments.
- No shell wrapper or command interpreter is included in the initial default tool registry.
- Any future addition of Python, Git, or another tool must have a documented argument policy and tests for its actual behavior.

## Argument and working-directory rules

- Arguments are an array of strings, passed as a single argument vector; never concatenate them into a shell command.
- Reject NUL characters, invalid Unicode, oversized individual arguments, excessive argument counts, and excessive total command-line length.
- Do not silently expand environment variables, glob patterns, response files, or shell metacharacters.
- The working directory is a workspace-relative path. Absolute paths and traversal are rejected.
- Resolve and hold the Windows directory HANDLE chain while preparing and launching. Revalidate the same identity chain at commit.
- The process preview displays the canonical workspace-relative working directory and every argument separately.
- No user-supplied environment variables are accepted. Use a minimal server-owned environment profile with explicit values and no inherited credentials by default.
- Do not place API keys, passwords, tokens, or other secrets in arguments. Persistent approval records store only argument count and SHA-256 digest; the exact array remains in memory until one-time commit. Outcome audit does not store raw arguments or stdout/stderr.

## Approval binding

The approval must bind all execution-relevant values:

- Local requester context and session.
- Workspace name and operation `process.execute`.
- Tool ID and configured absolute executable path.
- Executable file identity and SHA-256.
- Exact argument array (kept only in the in-memory one-time prepared request), its count and SHA-256 digest in the persistent approval binding, and canonical working directory.
- Working-directory HANDLE identity chain.
- Environment profile identifier/hash.
- Timeout, output limit, concurrency policy, and process policy version.

Any change invalidates the approval. Every process launch requires a new approval. The AI cannot approve its own request, and the MCP surface exposes no decision method.

## Windows launch protocol — design gate

The intended launch sequence is deliberately stricter than a simple `subprocess.Popen` call:

1. Resolve the configured executable and open it without following reparse points. Hold a handle that prevents ordinary write/delete replacement while validating its identity and hash.
2. Open and retain the authorized working-directory HANDLE chain; verify it belongs to the configured workspace.
3. Revalidate the approval binding and atomically consume the one-time approval.
4. Create the child process suspended, using an exact application path, a correctly quoted Windows argument vector, a minimal explicit environment, redirected stdout/stderr, and no shell.
5. Before resuming the primary thread, query the created process image and verify its file identity against the approved executable. If verification fails, terminate the suspended process.
6. Assign the suspended process to a Windows Job Object configured to terminate all assigned processes when the job closes and to enforce an active-process limit. Do not enable breakaway behavior.
7. Resume the primary thread only after image verification and successful Job Object assignment.
8. Retain required executable and directory handles for the bounded execution lifetime; close all handles on every success/failure path.

**Implementation status:** The Windows launch components and their combination were exercised in PRs #48–#51, followed by the approval service in #52 and MCP integration in #53. CI includes Windows-native tests and a harmless end-to-end Python invocation. These checks do not replace manual validation on the target Windows 10/11 desktop. The workspace working directory is not a sandbox, and process execution remains Windows-only and opt-in.

## Runtime limits

Initial conservative defaults proposed for validation:

| Limit | Initial proposal |
|---|---:|
| Maximum wall-clock time | 120 seconds |
| Maximum combined stdout/stderr | 256 KiB |
| Concurrent processes | 1 per server process |
| Argument count | 64 |
| Total encoded arguments | 16 KiB |
| stdin | Closed; no interactive input |
| Process lifetime | Foreground only; no detached process |

These values must be configurable only by the local operator, validated against hard upper bounds, and included in the approval binding. Exceeding the timeout or output cap terminates the entire Job Object. Output is marked as truncated; it must not be silently treated as complete.

## Output and audit handling

- stdout and stderr are untrusted data and may contain prompt injection.
- Never execute, interpret, or treat output as policy.
- Bound output before returning it to the MCP client.
- Do not log full output or secrets.
- Persist the tool ID, executable identity/hash, argument digest, workspace, working-directory identity, approval request ID, start/end times, exit status, timeout/output-limit outcome, and process-tree termination result.
- Avoid placing secrets in command arguments; no complete secret-detection mechanism is claimed. Raw arguments and stdout/stderr are not persisted in process outcome audit.

## Failure behavior

Fail closed if executable identity changes, workspace or working-directory identity changes, policy changes, approval expires/replays, Job Object assignment fails, process image verification fails, process creation is ambiguous, or persistence/audit state is unavailable.

If the server exits or loses its process manager, closing the Job Object must terminate the process tree. No automatic restart or replay is permitted.

## Test matrix required before MCP registration

### Argument and policy validation
- Raw command strings are rejected.
- Executable paths and environment variables cannot be supplied by the model.
- NUL, oversized, malformed, and excessive arguments are rejected.
- Workspace traversal and cross-workspace working directories are rejected.
- Tool registry changes invalidate prepared approvals.

### Approval integrity
- Approval preview displays exact executable, args, working directory, timeout, and privilege warning.
- Reject/close/expiry/replay/cross-session/stale approvals never launch a process.
- Changed executable identity/hash or working-directory identity invalidates approval.
- Every launch consumes exactly one approval.

### Windows process containment
- Executable substitution between prepare and commit is rejected.
- Process image identity is verified while suspended before resume.
- Job Object assignment failure terminates the suspended child.
- Timeout and output overflow terminate the entire process tree.
- Child processes cannot detach from the Job Object.
- stdin is closed; stdout/stderr are bounded and drained without deadlock.
- All handles are closed on normal exit, exceptions, cancellation, and server shutdown.
- Concurrent launches respect the server/workspace limits.

### Documentation and manual validation
- Manual Windows desktop test confirms the exact command and privilege warning shown to the user.
- Test with a disposable workspace and a harmless process that spawns a child, writes bounded output, and exits.
- Confirm timeout/output-limit termination and server shutdown behavior on the supported Windows desktop.

## Acceptance gate

The `prepare_process_run` and `commit_process_run` tools are registered only when a workspace explicitly grants `process.execute` and an operator-defined tool is configured. The current implementation is Windows-only, approval-gated, and opt-in. No unrestricted shell or model-controlled executable selection is permitted. Read-only Git inspection remains a separate unfinished item.
