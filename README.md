# DevBridge MCP

A self-hosted Model Context Protocol server that gives compatible AI clients controlled access to development workspaces on the user's computer.

> **Status:** Documentation foundation only. The server, approval UI, and remote gateway have not yet been implemented.

## Goals
- Let multiple compatible AI clients inspect, edit, and test code in authorized workspaces.
- Isolate client identities, sessions, permissions, and workspaces.
- Require human approval for sensitive operations.
- Build locally on Windows 10 first, with a portable core for future Linux support.
- Add secure remote access only after the local MVP is validated.

## Planned stack
Python 3.12, official MCP Python SDK, local STDIO, remote Streamable HTTP (later), SQLite, and pytest. Dependency versions will be pinned and tested.

## Documentation
- [Project specification](docs/PROJECT_SPEC.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security model](docs/SECURITY.md)
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md)

## Delivery sequence
1. Python package, configuration, logging, tests, and minimal STDIO server.
2. Workspace registry and secure read-only file tools.
3. Human approval workflow and safe file mutations.
4. Controlled process execution and Git inspection.
5. Multi-client and session isolation.
6. Remote HTTP transport and Cloudflare Tunnel.

## Security principles
- Default deny and least privilege.
- No unrestricted shell access.
- AI clients cannot approve their own requests.
- Bind approvals to exact client, session, workspace, arguments, and resource state.
- Treat repository content and tool output as untrusted data.
- Never expose secrets in prompts, logs, or tool results.

## Current limitations
This repository currently contains documentation only. Planned capabilities must not be represented as implemented until built and tested.
