# Phase 3 — Approval-Bound Process Service Foundation

## Status

This document describes the service foundation. PR #53 subsequently registered `prepare_process_run` and `commit_process_run` in the MCP server, but only when the workspace explicitly grants `process.execute` and an operator-defined process tool is configured. Windows end-to-end coverage uses a harmless Python invocation and a test double for the trusted approval transport. Manual validation on the target Windows desktop remains required.

## Operator-owned tool registry

Executables are defined locally in TOML. An MCP caller can select a tool ID but cannot supply an executable path.

Example registry entry:

    [process_tools.pytest]
    executable = 'C:\Python312\python.exe'
    description = 'Run approved test invocations'
    timeout_seconds = 20
    max_output_bytes = 262144

The parser:
- Allows at most 32 tool entries.
- Requires a lower-case tool ID.
- Requires an absolute local Windows drive path; UNC, device, drive-relative, ADS, traversal, ambiguous separators, reserved device names, control characters, and Unicode format/bidirectional-control characters are rejected.
- Bounds timeout to 0.05–30 seconds and combined output to 1 byte–1 MiB.
- Rejects unknown keys and invalid types.
- Allows process.execute as a workspace operation only when at least one operator-defined process tool exists.

This registry is not an executable allow-list by itself: an operator must review the executable path and the behavior of the selected program. Registering an interpreter can still permit arbitrary code through its arguments.

## Approval binding

The internal ProcessApplicationService implements a two-step workflow:

1. Prepare validates the server-owned tool ID, workspace grant, argument array, working-directory path, executable identity/hash, and working-directory HANDLE identity chain.
2. The trusted Windows approval UI receives the exact executable, executable file identity and SHA-256, exact argument array, absolute workspace root and current directory, timeout, output limit, and a prominent warning that the child runs with the server account's privileges.
3. The approval record binds all execution-relevant values, including the policy version and process-tool registry version.
4. Commit rechecks the workspace grant, policy version, tool registry version, executable identity/hash, and directory identity chain.
5. The SQLite approval record is atomically consumed before process launch. Commit accepts only the request ID.
6. The Windows runner independently reopens and compares the expected executable identity/hash and working-directory identity before creating the child.
7. A single active process is allowed per service instance. Approved requests are one-use and expire.
8. The outcome audit stores only tool ID, executable hash, argument digest, process ID, exit code, timeout/output-limit status, duration, and a sanitized exception type. It does not copy stdout, stderr, or raw arguments into the outcome event.

## Security boundary

The selected working directory is not a sandbox. A child process runs with the DevBridge account's privileges and may access resources outside the workspace or use the network. Approval is required for every run; the approval UI must be reviewed independently of the model request.

Raw arguments are not persisted. The private approval database stores only the argument count and SHA-256 digest; the exact argument array remains in the in-memory one-time request and is shown in the trusted approval preview. A server restart makes outstanding in-memory requests uncommittable and they expire. Do not run tools that print secrets or private data: stdout and stderr are returned to the requesting AI client. The UI warning is not a secret-detection mechanism.

## Deliberately not exposed yet

- No prepare_process_run or commit_process_run MCP tools are registered in this milestone.
- The server runtime does not yet compose this service.
- No unrestricted shell or command-string interface exists.
- No Linux process adapter exists.
- No OS sandbox, network restriction, per-tool argument schema, or interactive stdin exists.
- Manual Windows desktop validation remains required before any MCP exposure.

The next milestone must integrate the service into server composition, add MCP end-to-end tests with the trusted UI transport mocked, and verify the Windows runner with harmless configured executables before enabling the opt-in workspace operation.
