# DevBridge MCP

**Language: [English](README.md) | [فارسی](README.fa.md)**

DevBridge MCP is a self-hosted Model Context Protocol (MCP) server that gives compatible AI clients controlled access to explicitly registered development workspaces.

> **Current status:** Workspace discovery, directory listing, and bounded UTF-8 text reads are implemented. On Windows, the MCP read/list path uses handle-relative traversal on the supported local NTFS profile. The trusted approval foundation, Windows approval UI, and create/replace previews exist, but no file mutation is currently executed through MCP. Process execution, remote access, and multi-client identity management are not enabled. This is not a production-hardened security release.

## Project goals

- Provide controlled access to development workspaces.
- Limit access to workspaces explicitly registered by the user.
- Separate client identity, sessions, permissions, and workspaces in later phases.
- Require trusted human approval before enabling sensitive mutations or process execution.
- Validate the local Windows implementation before adding remote access.
- Preserve a portable core for future platform support.

## Technology

- Python 3.12
- Official MCP Python SDK 2.3.0
- TOML configuration
- pytest
- PyWin32 (Windows-only development dependency for approval IPC)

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
```

Only explicitly configured, existing absolute local directories are registered. UNC/network roots, symbolic links, junctions, and reparse points are rejected. Do not register broad locations such as an entire user profile or drive.

Start the local MCP server:

```powershell
devbridge
```

The server waits for an MCP host over STDIO. Standard output is reserved for protocol messages; application logs are written to stderr.

## Current MCP tools

| Tool | Purpose |
|---|---|
| `get_server_status` | Reports version, implementation stage, and transport |
| `list_workspaces` | Lists enabled workspaces from local configuration |
| `list_directory(workspace, path="")` | Lists one directory level, capped at 200 entries |
| `read_text_file(workspace, path)` | Reads UTF-8 text files up to 1 MiB |

Paths are relative to a named workspace and use forward slashes between components. Absolute paths, traversal, ambiguous separators, UNC paths, Windows alternate data streams, and trailing-dot/space names are rejected. Binary files, invalid UTF-8, and files over the configured limit are not readable.

## Security boundaries and disabled capabilities

- Current MCP tools are read/list only. File creation, editing, replacement, moving, and deletion are not executed.
- Create/replace previews can be bound to an internal approval record, but there is no commit path or mutating MCP tool yet.
- The trusted Windows approval UI and IPC are implemented as internal components; their presence does not enable file mutations.
- Shell/process execution and Git command execution are unavailable.
- No remote listener, HTTP transport, or Cloudflare Tunnel is enabled.
- Current identity is a server-created process-local STDIO context; independent multi-client authentication is not yet provided.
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
- [Windows create recovery process-interruption tests](docs/PHASE2C_WINDOWS_CREATE_RECOVERY_CRASH_TESTS.md)
- [دفتر ثبت تراکنش و طبقه‌بندی بازیابی](docs/PHASE2C_CREATE_TRANSACTION_JOURNAL.fa.md)

## High-level roadmap

1. Python foundation, configuration, logging, and MCP STDIO server.
2. Workspace registry and read-only tools.
3. Complete security gates and implement narrowly scoped, human-approved file mutations.
4. Controlled process execution and Git inspection.
5. Multi-client identity and session isolation.
6. Remote HTTP transport and secure connectivity.

The [implementation plan](docs/IMPLEMENTATION_PLAN.md) is the source of truth for detailed progress and scope.
