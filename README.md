# DevBridge MCP

A self-hosted Model Context Protocol server that gives compatible AI clients controlled access to development workspaces on the user's computer.

> **Status:** Phase 0 foundation in progress. The current implementation provides configuration, stderr logging, and a minimal local STDIO MCP server. Workspace access, approvals, process execution, and remote access are not implemented.

## Goals
- Let multiple compatible AI clients inspect, edit, and test code in authorized workspaces.
- Isolate client identities, sessions, permissions, and workspaces.
- Require human approval for sensitive operations.
- Build locally on Windows 10 first, with a portable core for future Linux support.
- Add secure remote access only after the local MVP is validated.

## Technology
- Python 3.12
- Official MCP Python SDK 2.3.0
- TOML configuration (Python standard library)
- pytest for tests

The SDK is pinned to the 2.x API. Its v2 line is the current stable release line and contains breaking changes from v1. See the [official installation guide](https://py.sdk.modelcontextprotocol.io/get-started/installation/).

## Quick start

Create and activate a virtual environment, then install the project:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Copy `config.toml.example` to `config.toml` and optionally set `DEVBRIDGE_CONFIG` to its absolute path:

```powershell
Copy-Item .\config.toml.example .\config.toml
$env:DEVBRIDGE_CONFIG = (Resolve-Path .\config.toml).Path
```

Start the local MCP server:

```powershell
devbridge
```

The process waits for an MCP host on STDIO. It should not print a startup banner to stdout; stdout is reserved for protocol messages. Logs are written to stderr.

Run tests:

```powershell
python -m pytest
```

## Current MCP tool

- `get_server_status`: returns the application version and implementation stage. It does not read or modify workspace files.

## Documentation
- [Project specification](docs/PROJECT_SPEC.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security model](docs/SECURITY.md)
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md)

## Security boundaries in this milestone
- No filesystem or workspace tools are exposed.
- No process or shell execution is exposed.
- No client identity is accepted from tool arguments.
- Shared domain errors and operation result invariants are defined for future application services.
- No remote listener is started.
- Configuration rejects unknown keys and is size-limited.
- Logs are sent to stderr and common credential formats are redacted.

These are foundation safeguards, not a completed security model.

## Delivery sequence
1. Python package, configuration, logging, tests, and minimal STDIO server.
2. Workspace registry and secure read-only file tools.
3. Human approval workflow and safe file mutations.
4. Controlled process execution and Git inspection.
5. Multi-client and session isolation.
6. Remote HTTP transport and Cloudflare Tunnel.

## Important
Do not represent planned capabilities as implemented until built and tested. See [SECURITY.md](docs/SECURITY.md) and [IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).
