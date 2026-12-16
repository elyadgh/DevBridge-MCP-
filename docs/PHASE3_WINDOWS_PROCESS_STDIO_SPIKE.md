# Windows Bounded Process I/O Spike

## Status

This is an isolated extension to the suspended-process/Job Object spike. It is not registered with MCP, approval services, or the server runtime.

## What it validates

- Creates stdin, stdout, and stderr anonymous pipes with inheritable security attributes.
- Uses STARTUPINFOEX and PROC_THREAD_ATTRIBUTE_HANDLE_LIST so the child inherits only the three intended standard handles.
- Closes the parent's stdin write end immediately after launch so the child receives EOF; no interactive input is provided.
- Starts stdout and stderr reader threads before resuming the suspended process.
- Enforces one combined output byte budget across stdout and stderr.
- Terminates the Job Object when the combined output budget is exceeded or the wall-clock timeout expires.
- Closes the Job Object after the root process exits so descendants cannot keep pipe writers alive.
- Returns stdout and stderr as separate bounded byte strings and reports timeout/output-limit outcomes.

## Limits

- The spike uses a fixed 1 MiB hard maximum; the default is 256 KiB.
- The executable is pinned and verified by the existing process-launch spike.
- The current working directory is the executable directory, not an authorized workspace.
- No trusted approval, workspace HANDLE chain, process registry, MCP integration, or audit service exists.
- This is not a sandbox. The process runs with the server account's privileges.
- Output is untrusted data; callers must not execute or interpret it as policy.

## Required next gates

1. Validate pipe inheritance and handle-list behavior on supported Windows desktops.
2. Add tests for pipe reader errors, handle cleanup, and output overflow on both stdout and stderr.
3. Pin the authorized workspace working directory and bind it to approval.
4. Add server-shutdown/cancellation tests and ensure every reader thread/handle terminates.
5. Integrate with the trusted approval flow only after the above tests pass.

Do not expose this spike as an MCP tool.
