# DevBridge MCP — Project Specification

## Overview
DevBridge MCP is a self-hosted Model Context Protocol server that lets compatible AI clients work with explicitly authorized development workspaces on the user's computer. Windows 10 is the first target; the core remains portable for future Linux support.

## Goals
- Local MCP access for multiple AI clients; secure remote access in a later phase.
- Workspace-scoped file and process operations.
- Human approval for sensitive or destructive actions.
- Isolated clients, sessions, and permissions.
- Shared core services across transports.
- Auditable operations and recoverable state.

## Initial non-goals
Unrestricted remote desktop, unrestricted shell access, AI-controlled approval, unattended self-updating, untested MCP-host compatibility claims, Linux production support in the first release, and general-purpose workflow automation.

## Planned technology
| Area | Choice |
|---|---|
| Language / baseline | Python 3.12 |
| Initial OS | Windows 10 |
| Protocol | Official MCP Python SDK |
| Local transport | STDIO |
| Remote transport | Streamable HTTP, later |
| Persistence | SQLite |
| Configuration | TOML and environment variables for secrets |
| Tests | pytest |

Pin dependency versions and verify them in automated tests.

## Client and session model
Each AI client has a distinct server-managed identity and permission set. Sessions are isolated and associated with authorized workspace context. Client IDs supplied as tool arguments are not authenticated identity. Revocation invalidates credentials, sessions, and pending approvals.

## Functional requirements

### Workspaces
- Register named workspaces using explicit absolute roots.
- Enable/disable workspaces and assign per-client permissions.
- Enforce workspace containment on every operation.
- Reject traversal and unsafe symlinks, junctions, reparse points, and UNC paths by default.

### Files
Read tools: list directory entries, read text files, and inspect safe metadata. Enforce size, depth, and output limits.

Mutation tools: create, edit, move, rename, and delete. Show a preview or unified diff before approval. Revalidate target path and resource state immediately before applying. Prefer atomic writes and recoverable backups. Deletion requires separate explicit confirmation.

### Processes
Use a dedicated process manager. Use argument arrays, authorized working directories, filtered environments, timeouts, output limits, and concurrency limits. Every terminal command requires approval in the initial release. No unrestricted shell execution.

### Git and tests
Read-only Git status, diff, branch, and commit inspection may be available without approval. Git mutations and test commands require approval. Destructive Git actions must be separately authorized.

### Audit and recovery
Record client/session/workspace, operation, approval decision, timestamps, and outcome. Redact secrets and avoid logging unrestricted file contents. Pending approvals expire or fail closed after restart unless safety can be re-established.

## Approval policy
Sensitive operations are approved only by the human through a trusted local approval surface. An AI client cannot approve its own request.

An approval is single-use and bound to the authenticated client, session, workspace, exact operation and canonical arguments, relevant resource state (such as a file hash/version), unique request ID, and short expiry. Any change invalidates it. Enforcement belongs in the application/core layer.

| Operation | Initial policy |
|---|---|
| Read authorized files / list directories | No approval |
| Create, edit, or move files | Preview and approval |
| Delete files/directories | Explicit confirmation |
| Terminal commands | Approval every time |
| Git reads | No approval |
| Git mutations / external side effects | Explicit approval |

## Security requirements
Default-deny authorization; safe path resolution; TOCTOU mitigation; protection against traversal and filesystem redirection; secret redaction; independent remote authentication; TLS; request, output, process, and concurrency limits; audit logging; and treating workspace content/tool output as untrusted data.

See [SECURITY.md](SECURITY.md).

## Architecture requirements
Local STDIO and remote Streamable HTTP adapters use the same application services. Transport handlers contain no independent business or authorization rules. The core has no Windows-specific dependencies; OS behavior is isolated in platform adapters.

See [ARCHITECTURE.md](ARCHITECTURE.md).

## Delivery
Build and validate the local-only MVP first. Add remote transport and Cloudflare Tunnel only after local authorization, approval, workspace isolation, and audit behavior pass tests. See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

## Definition of done
A feature is complete only when authorization boundaries and failure cases are tested, sensitive actions follow approval policy, tests pass, behavior is documented, and success claims are supported by observed execution results.
