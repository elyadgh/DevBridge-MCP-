# Windows Suspended Process and Job Object Spike

## Status

This is an isolated Windows API experiment. It is not registered with the MCP server, approval service, or runtime. It must not be treated as a usable process-execution feature.

## What the spike validates

- Opens an absolute executable path without following a final reparse point.
- Rejects resolved link paths and files with multiple hard links.
- Holds an executable HANDLE with read sharing only, then calculates SHA-256 and reads its file identity from that HANDLE.
- Creates a Windows Job Object with kill-on-last-handle-close and an active-process limit.
- Creates the process in a suspended state using an exact application path and a Windows argument vector.
- Queries the suspended process image path, reopens that image, and compares its file identity and SHA-256 to the pinned executable.
- Assigns the suspended process to the Job Object before resuming its primary thread.
- Applies a bounded wall-clock timeout; timeout terminates the Job Object.
- Closing the Job Object terminates any surviving descendants, including a child that outlives its root process.

## Explicit limitations

- No MCP tool, approval binding, workspace policy, or process registry integration.
- No stdout/stderr capture, output cap, or deadlock-safe pipe draining yet.
- No workspace-relative working-directory HANDLE pinning.
- No full environment policy or secret redaction; the spike uses a small fixed environment only.
- No CPU, memory, I/O, or network sandbox.
- A process runs with the same Windows account privileges as the server. A workspace path is not an OS sandbox.
- No claim of compatibility with every Windows 10/11 build, nested Job Object policy, endpoint security product, or filesystem filter.
- This is not a production-ready process manager.

## Test coverage

Windows-only tests exercise:
- A process started suspended and verified before resume, with its exact exit code returned.
- Timeout and Job Object termination.
- Termination of a child process after the root process exits and the Job Object closes.
- Rejection of a relative executable path and invalid arguments.

The tests use harmless Python processes and temporary files. The spike is not exposed to MCP clients.

## Next gates

Before any application-service or MCP integration:
1. Validate the API behavior on the supported Windows desktop and CI runners.
2. Add bounded stdout/stderr capture with concurrent draining and output-overflow termination.
3. Pin and revalidate the authorized workspace working-directory HANDLE chain.
4. Add cancellation, server-shutdown, concurrent-launch, handle-leak, and nested-job failure tests.
5. Design the trusted approval preview and bind every execution parameter.
6. Explicitly document that execution is not sandboxed to the workspace unless a separate OS isolation mechanism is implemented.

If any native launch or Job Object invariant cannot be demonstrated, keep process execution disabled.
