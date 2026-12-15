# DevBridge MCP

A self-hosted Model Context Protocol server that gives compatible AI clients controlled, read-only access to explicitly registered development workspaces. File mutation, process execution, approvals, multi-client identity management, and remote access are later phases.

> **Status:** Phases 0–1 and Phase 2A are merged. Phase 2B protocol, Windows named-pipe adapter, and Tkinter child UI are under implementation review in draft PR #6. An internal `ApprovalService` exists, but it is not wired into the MCP server or a server-managed identity provider. The MCP server remains read-only; no mutation tools exist. Do not treat this as a security-hardened production release.

## Goals
- Let compatible AI clients inspect authorized development workspaces.
- Isolate client identities, sessions, permissions, and workspaces in later phases.
- Require human approval for sensitive operations before adding mutations or process execution.
- Build locally on Windows 10 first, with a portable core for future Linux support.
- Add secure remote access only after the local MVP is validated.

## Technology
- Python 3.12
- Official MCP Python SDK 2.3.0
- TOML configuration (Python standard library)
- pytest for tests
- PyWin32 312 (Windows-only development dependency for Phase 2B IPC)

The SDK is pinned to the 2.x API. See the [official installation guide](https://py.sdk.modelcontextprotocol.io/get-started/installation/).

## Quick start

Create and activate a virtual environment, then install the project:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Copy `config.toml.example` to `config.toml`, edit the workspace root, then set the configuration path:

```powershell
Copy-Item .\config.toml.example .\config.toml
notepad .\config.toml
$env:DEVBRIDGE_CONFIG = (Resolve-Path .\config.toml).Path
```

Example:

```toml
[app]
name = "DevBridge MCP"
log_level = "INFO"

[workspaces.project]
root = "C:/Users/YourName/Projects/example"
enabled = true
```

Only explicitly configured, existing absolute local directories are registered. UNC/network roots, symlinks, junctions, and reparse points are rejected. Do not register a broad directory such as an entire user profile or drive.

Start the local MCP server:

```powershell
devbridge
```

The process waits for an MCP host on STDIO. Stdout is reserved for protocol messages; application logs go to stderr.

Run tests:

```powershell
python -m pytest
```

## Current MCP tools

- `get_server_status`: reports version, stage, and transport.
- `list_workspaces`: lists enabled workspaces from the local TOML configuration.
- `list_directory(workspace, path="")`: lists one directory level; does not follow symbolic links or reparse points. Output is capped at 200 entries.
- `read_text_file(workspace, path)`: reads UTF-8 text files up to 1 MiB. Binary/non-UTF-8 files and oversized files are rejected.

Paths are relative to a named workspace. Use forward slashes between path components. Absolute paths, traversal, alternate separators, Windows alternate data streams, and ambiguous trailing-dot/space names are rejected.

## Security boundaries in this phase

- Only read-only filesystem tools are exposed; no file creation, edits, moves, or deletes.
- The Phase 2B approval UI/IPC code is an internal, not-yet-integrated draft; it does not expose an approval MCP tool.
- No process or shell execution is exposed.
- No remote listener is started.
- Workspace roots are configured locally; no client identity is accepted as an authentication claim.
- File reads use size limits, no-follow flags where available, and post-open file identity checks.
- Access decisions are logged without file contents or user-supplied path strings.
- Workspace contents and tool output remain untrusted data, never policy.

**Important limitation:** Python's portable path APIs cannot guarantee race-free, handle-relative traversal on every Windows filesystem. The current checks reject observed symlink/reparse-point components and reduce file-open races, but this phase is not a complete defense against a hostile local process racing filesystem changes. Windows-specific handle-based hardening remains required before claiming that threat is fully mitigated.

## Manual Windows approval UI smoke test

On Windows 10/11, after installing the project with the `[dev]` extra, run:

```powershell
python .\scripts\approval_ui_smoke_test.py
```

This opens a test-only approval dialog backed by a temporary SQLite database. Approve, Reject, or close the window to exercise the decision path. It does not read or modify workspace files and does not execute processes. The temporary database is removed when the script exits.

## Documentation
- [Project specification](docs/PROJECT_SPEC.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security model](docs/SECURITY.md)
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md)
- [Phase 2 approval design](docs/PHASE2_APPROVAL_DESIGN.md)
- [Phase 2B trusted approval UI/IPC design](docs/PHASE2B_TRUSTED_APPROVAL_UI.md)

## Delivery sequence
1. Python package, configuration, logging, tests, and minimal STDIO server.
2. Workspace registry and bounded read-only file tools.
3. Human approval workflow and safe file mutations.
4. Controlled process execution and Git inspection.
5. Multi-client and session isolation.
6. Remote HTTP transport and Cloudflare Tunnel.

Do not represent planned capabilities as implemented until built and tested.
