# DevBridge MCP

**Language: [English](README.md) | [فارسی](README.fa.md)**

DevBridge MCP is a self-hosted Model Context Protocol (MCP) server that gives compatible AI clients controlled access to explicitly registered development workspaces.

> **Current status:** The local STDIO server and a separate authenticated Streamable HTTP preview are implemented. The HTTP gateway binds only to `127.0.0.1:8765`, requires a bearer credential plus a server-issued DevBridge session header, and exposes a read-only tool surface (status, granted workspace listing, directory listing, and bounded text reads). It is not a public listener, has no Cloudflare integration, and has not been certified with any particular MCP host. Client identity, sessions, and workspace grants are enforced by the HTTP adapter; STDIO remains process-local. Workspaces are read-only by default. On Windows, `file.create` can be opted in separately. Existing-file replacement requires the paired grants `file.replace` and `file.recover`; this registers preview/commit tools plus separately approved recovery tools. Replacement uses a journalled backup-then-publish protocol, retains the original backup, and has a short interval where the target name is absent; it is not atomic. Windows process execution is available only when an operator configures a named executable and explicitly grants `process.execute` to a workspace; every run requires trusted local approval. The child is **not sandboxed** to the workspace. Git inspection, host compatibility certification, public remote deployment, Cloudflare Tunnel integration, and production Linux support remain unimplemented. This is not a production-hardened security release.

## Project goals

- Provide controlled access to development workspaces.
- Limit access to workspaces explicitly registered by the user.
- Enforce independent client identity, sessions, permissions, and workspace grants on the authenticated HTTP preview.
- Require trusted human approval before enabling sensitive mutations or process execution.
- Validate the local Windows implementation before enabling public or tunneled remote access.
- Preserve a portable core for future platform support.

## Technology

- Python 3.12
- Official MCP Python SDK 2.3.0
- TOML configuration
- pytest
- PyWin32 (Windows-only runtime dependency for trusted approval IPC)

See the [official MCP Python SDK installation guide](https://py.sdk.modelcontextprotocol.io/get-started/installation/).

## Installation and quick start

Create and activate a virtual environment, then install the project:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Copy the example configuration and edit the workspace root:

```powershell
Copy-Item .\config.toml.example .\config.toml
notepad .\config.toml
$env:DEVBRIDGE_CONFIG = (Resolve-Path .\config.toml).Path
```

Example configuration:

```toml
[app]
name = "DevBridge MCP"
log_level = "INFO"

[workspaces.project]
root = "C:/Users/YourName/Projects/example"
enabled = true
# Optional: explicitly enable new-file creation on Windows only.
# operations = ["directory.list", "file.read", "file.create"]
# Optional: replace existing UTF-8 text files and enable explicit recovery together.
# operations = ["directory.list", "file.read", "file.replace", "file.recover"]
# Optional: allow approved execution of operator-configured process tools (Windows only).
# A child process is NOT sandboxed to the workspace.
# operations = ["directory.list", "file.read", "process.execute"]

# Define each executable locally; MCP callers may select only the tool ID.
# [process_tools.python]
# executable = "C:/Python312/python.exe"
# description = "Run approved Python tasks"
# timeout_seconds = 10
# max_output_bytes = 8192
```

Omitting `operations` keeps the workspace read-only. `file.create` is Windows-only and requires explicit trusted UI approval for every operation. `file.replace` and `file.recover` must be enabled together; each replacement and each recovery step requires its own trusted UI approval. Replacement is limited to UTF-8 text files, with a bounded preview, a 1 MiB original-file limit, and an 8 KiB replacement-content limit. Only explicitly configured, existing absolute local directories are registered. UNC/network roots, symbolic links, junctions, and reparse points are rejected. Do not register broad locations such as an entire user profile or drive.

Start the local MCP server:

```powershell
devbridge
```

The server waits for an MCP host over STDIO. Standard output is reserved for protocol messages; application logs are written to stderr.

## Local client credential administration (Windows only)

A separate local-only command provisions credentials and workspace grants for the authenticated loopback HTTP gateway. It is not an MCP tool; the gateway itself is started separately.

```powershell
devbridge-admin client create --label "Build agent"
devbridge-admin client rotate CLIENT_ID
devbridge-admin client revoke CREDENTIAL_ID
devbridge-admin client disable CLIENT_ID
```

- Credentials contain a 256-bit random secret and expire after 90 days by default; use `--expires-in-days` to select 1–3650 days.
- The bearer credential is printed once. Copy it immediately; DevBridge stores only its SHA-256 digest and cannot recover the plaintext.
- Rotation revokes the previous credential in the same database transaction that inserts the replacement.
- Disabling a client revokes its unrevoked credentials.
- **Important:** credentials are accepted only by the authenticated loopback HTTP gateway described below. They do not authenticate the STDIO transport and must not be exposed through a public listener or unverified tunnel.

## Current MCP tools

| Tool | Purpose |
|---|---|
| `get_server_status` | Reports version, implementation stage, and transport |
| `list_workspaces` | Lists enabled workspaces from local configuration |
| `list_directory(workspace, path="")` | Lists one directory level, capped at 200 entries |
| `read_text_file(workspace, path)` | Reads UTF-8 text files up to 1 MiB |
| `prepare_create_file(workspace, path, content)` | Windows only; previews a new file and requests trusted local approval when opted in |
| `commit_create_file(request_id)` | Windows only; commits one previously approved request ID, with no mutable path/content arguments |
| `prepare_replace_file(workspace, path, content)` | Windows only; previews replacing an existing UTF-8 text file and requests approval |
| `commit_replace_file(request_id)` | Windows only; commits one approved replacement and retains the original backup |
| `list_replace_recovery_candidates(workspace)` | Lists unfinished replacement transactions in one authorized workspace |
| `prepare_file_recovery(transaction_id)` | Requests separate approval for one server-classified recovery action |
| `commit_file_recovery(request_id)` | Executes one approved recovery step; path/action arguments are not accepted |
| `prepare_process_run(workspace, tool_id, arguments, working_directory="")` | Windows only; previews an operator-configured process and requests trusted local approval when `process.execute` is explicitly granted |
| `commit_process_run(request_id)` | Windows only; executes one approved process request; accepts no executable or argument values |

Paths are relative to a named workspace and use forward slashes between components. Absolute paths, traversal, ambiguous separators, UNC paths, Windows alternate data streams, and trailing-dot/space names are rejected. Binary files, invalid UTF-8, and files over the configured limit are not readable.

## Security boundaries and disabled capabilities

- Without explicit per-workspace mutation grants, the server exposes only read/list tools.
- Opt-in `file.create` creates new files only; it cannot replace an existing target.
- `file.replace` and `file.recover` are paired workspace grants. Every replacement and each subsequent recovery action has a distinct one-time approval.
- Every create and replace requires trusted Windows UI approval, a one-time request ID, commit-time policy/fingerprint revalidation, and a durable transaction journal.
- Replace is backup-then-publish, not atomic. The target name is briefly absent between two handle-relative no-replace renames. The original backup is retained; no automatic backup cleanup occurs.
- Recovery never runs automatically at startup. Recovery candidates are listed and handled one action/approval at a time; ambiguous namespace states require manual review.
- No unrestricted shell or command-string execution exists. The only process execution surface is the configured, Windows-only, approval-gated `prepare_process_run` / `commit_process_run` pair behind explicit per-workspace opt-in.
- A process runs with the DevBridge account's privileges; the workspace working directory is not a sandbox and does not prevent access to other files or the network.
- Git inspection tools are not implemented.
- The authenticated HTTP gateway is available only on loopback (`127.0.0.1:8765`) and exposes read-only tools. No public listener or Cloudflare Tunnel is enabled.
- The STDIO transport retains its process-local identity. Independent client authentication is available only through the HTTP gateway.
- On Windows, file reads and directory listings use held handles and relative traversal on the supported local fixed-NTFS profile.
- The portable non-Windows path does not provide the same handle-relative guarantees.
- CI does not replace interactive testing on a real Windows desktop or randomized/concurrent stress testing.

**Security principle:** Workspace files, logs, and tool output are untrusted data. They must never be able to change server policy or make human approval decisions. Planned capabilities must not be described as implemented capabilities.

## Running tests

```powershell
python -m pytest
```

To manually launch the test approval dialog on Windows 10/11:

```powershell
python .\scripts\approval_ui_smoke_test.py
```

The script uses a temporary SQLite database and exercises Approve, Reject, and window-close behavior only. It does not read or modify workspace files or execute processes.

## Technical documentation

- [Project specification](docs/PROJECT_SPEC.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security model](docs/SECURITY.md)
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md)
- [Phase 2 approval design](docs/PHASE2_APPROVAL_DESIGN.md)
- [Phase 2B trusted approval UI/IPC design](docs/PHASE2B_TRUSTED_APPROVAL_UI.md)
- [Windows handle-relative filesystem adapter design](docs/PHASE2C_WINDOWS_FILESYSTEM_ADAPTER_DESIGN.md)
- [Windows create-only staged publication spike](docs/PHASE2C_WINDOWS_CREATE_ONLY_STAGED_PUBLICATION.md)
- [Create transaction journal and recovery classifier](docs/PHASE2C_CREATE_TRANSACTION_JOURNAL.md)
- [Windows handle-relative recovery file access](docs/PHASE2C_WINDOWS_RECOVERY_FILE_HANDLES.md)
- [Windows create transaction recovery executor](docs/PHASE2C_WINDOWS_CREATE_RECOVERY.md)
- [Windows private state directory ACL](docs/PHASE2C_WINDOWS_PRIVATE_STATE_DIRECTORY.md)
- [Journal-aware Windows create adapter](docs/PHASE2C_JOURNALLED_WINDOWS_CREATE_ADAPTER.md)
- [Approved create application service](docs/PHASE2C_CREATE_APPLICATION_SERVICE.md)
- [Opt-in Windows create tools and server lifecycle](docs/PHASE2C_SERVER_CREATE_OPT_IN.md)
- [Opt-in Windows replace and recovery MCP tools](docs/PHASE2C_SERVER_REPLACE_OPT_IN.md)
- [Phase 3 controlled process execution design](docs/PHASE3_CONTROLLED_PROCESS_EXECUTION_DESIGN.md)
- [طرح فارسی اجرای کنترل‌شدهٔ فرایندها](docs/PHASE3_CONTROLLED_PROCESS_EXECUTION_DESIGN.fa.md)
- [Windows process launch spike](docs/PHASE3_WINDOWS_PROCESS_LAUNCH_SPIKE.md)
- [آزمایش اجرای فرایند ویندوز](docs/PHASE3_WINDOWS_PROCESS_LAUNCH_SPIKE.fa.md)
- [Windows bounded process I/O spike](docs/PHASE3_WINDOWS_PROCESS_STDIO_SPIKE.md)
- [آزمایش محدودسازی ورودی/خروجی فرایند در Windows](docs/PHASE3_WINDOWS_PROCESS_STDIO_SPIKE.fa.md)
- [Windows workspace working-directory pin spike](docs/PHASE3_WINDOWS_PROCESS_CWD_PIN_SPIKE.md)
- [آزمایش Pin پوشهٔ کاری Workspace در Windows](docs/PHASE3_WINDOWS_PROCESS_CWD_PIN_SPIKE.fa.md)
- [Combined Windows process launch spike](docs/PHASE3_WINDOWS_PROCESS_COMBINED_LAUNCH.md)
- [آزمایش ترکیبی اجرای فرایند در Windows](docs/PHASE3_WINDOWS_PROCESS_COMBINED_LAUNCH.fa.md)
- [Approval-bound process service foundation](docs/PHASE3_PROCESS_APPROVAL_SERVICE.md)
- [زیرساخت سرویس اجرای فرایند با تأیید انسانی](docs/PHASE3_PROCESS_APPROVAL_SERVICE.fa.md)
- [Windows create recovery process-interruption tests](docs/PHASE2C_WINDOWS_CREATE_RECOVERY_CRASH_TESTS.md)
- [دفتر ثبت تراکنش و طبقه‌بندی بازیابی](docs/PHASE2C_CREATE_TRANSACTION_JOURNAL.fa.md)
- [Replace design and journal](docs/PHASE2C_REPLACE_DESIGN.md)
- [Windows journalled replace adapter](docs/PHASE2C_WINDOWS_JOURNALLED_REPLACE_ADAPTER.md)
- [Replace recovery application service](docs/PHASE2C_REPLACE_RECOVERY_APPLICATION_SERVICE.md)
- [Replace recovery executor](docs/PHASE2C_WINDOWS_REPLACE_RECOVERY_EXECUTOR.md)

## High-level roadmap

1. Python foundation, configuration, logging, and MCP STDIO server.
2. Workspace registry and read-only tools.
3. Complete security gates and implement narrowly scoped, human-approved file mutations.
4. Controlled process execution and Git inspection.
5. Multi-client identity and session isolation.
6. Remote HTTP transport and secure connectivity.

The [implementation plan](docs/IMPLEMENTATION_PLAN.md) is the source of truth for detailed progress and scope.


## Authenticated HTTP preview (loopback only)

The first Streamable HTTP adapter is intentionally read-only and binds only to
`127.0.0.1:8765`. It is not a public or Cloudflare-enabled endpoint.

On Windows, create a client credential and grant only the required workspace
operations from a local terminal:

```powershell
devbridge-admin client create --label "Local MCP client"
devbridge-admin client grant <client-id> --workspace <workspace-name> --operations directory.list file.read
devbridge-http
```

The credential is shown once. A compatible client must first send it as a
Bearer credential to `POST /session`, retain the returned `session_id`, then
send both `Authorization: Bearer ...` and `X-DevBridge-Session` on every
request to `/mcp`. Session IDs are not credentials. The HTTP adapter exposes
only status, granted workspace listing, directory listing, and bounded text
read; it does not expose file mutations or process execution.

Client-host compatibility has not yet been certified. Do not expose this listener
through a tunnel, reverse proxy, or public interface.


## Alpha release status

The initial release target is `0.1.0a1` (PEP 440 pre-release). See the [Alpha release gates and known limitations](docs/ALPHA_RELEASE_CHECKLIST.md) before testing or deploying this experimental Windows-first developer preview.
