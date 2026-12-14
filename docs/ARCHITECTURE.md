# DevBridge MCP — Architecture

## Principles
- Local and remote transports share one application/core implementation.
- Authorization and approval are enforced in the core.
- Core logic is operating-system independent.
- Client, session, and workspace boundaries are explicit.
- Keep the MVP pragmatic; introduce abstractions only when justified.

## Component model
```mermaid
flowchart TB
  A[AI Client] --> S[Local STDIO Adapter]
  B[Remote MCP Host] --> C[Cloudflare Tunnel]
  C --> H[Loopback Streamable HTTP Adapter]
  S --> APP[Shared Application Services]
  H --> APP
  APP --> AUTH[Identity and Authorization]
  APP --> APR[Approval Manager]
  APP --> FILE[Workspace and File Services]
  APP --> PROC[Process Manager]
  APP --> GIT[Git Service]
  FILE --> OS[Platform Adapter]
  PROC --> OS
  GIT --> OS
  APP --> DB[(SQLite)]
  APR --> UI[Trusted Local Approval UI]
```

The remote path is a later phase. The HTTP listener binds to loopback only; Cloudflare Tunnel connects to that local listener. Router port forwarding is not required.

## Suggested package layout
```text
devbridge/
  config/
  domain/
  application/services/
  adapters/
    mcp_stdio.py
    mcp_http.py
    persistence/
    platform/
      base.py
      windows.py
      linux.py
  approval_ui/
tests/
  unit/
  integration/
  security/
docs/
```
Start with a small number of modules. Expand as implementation needs emerge.

## Layer responsibilities

### Domain
Operation types, client/session/workspace models, approval states, policy decisions, and domain errors. No imports from MCP SDK, HTTP framework, database driver, or OS-specific modules.

### Application
Orchestrates use cases: resolve authenticated context, authorize workspace access, validate arguments, request approval, revalidate resource state, execute through adapters, and persist audit state. This is the single enforcement point for application security policy.

### Transport adapters
STDIO and Streamable HTTP adapters translate MCP requests/responses and establish authenticated context. They contain no duplicate business rules. Remote authentication must be verified for each intended host.

### Platform adapters
Provide constrained filesystem and process primitives. Windows-specific drive paths, junctions, reparse points, and process creation stay in the Windows adapter. Future Linux behavior stays in the Linux adapter.

### Persistence
SQLite stores configuration references, clients, sessions, pending approvals, and audit records. Use transactions for approval consumption and audit writes. Hash credentials where possible and encrypt recoverable secrets.

### Trusted approval UI
A local user-controlled interface displays the exact operation, target workspace, arguments, and preview/diff. It sends the human decision to the local application service. The AI request channel cannot approve itself.

## Operation lifecycle
1. MCP adapter receives a request and resolves authenticated client/session context.
2. Application validates identity, permissions, workspace, and arguments.
3. Read-only operations execute through constrained platform services.
4. Sensitive operations create a pending approval and return pending status.
5. Trusted local UI displays the operation and obtains the human decision.
6. Application revalidates identity, permissions, arguments, and resource state.
7. Approval is atomically consumed; operation executes once; audit result is persisted.

A pending approval is not an execution success.

## Approval integrity
Store a random request ID, client/session/workspace IDs, operation, canonical arguments, resource fingerprints, expiry, decision provenance, and state. Consume atomically. Any mismatch invalidates the approval.

## Multi-client isolation
Each client has independent credentials and permissions. Session IDs are server-managed. Every operation checks the client/workspace grant. A client cannot select another identity by passing an ID in tool arguments. Revocation invalidates sessions and pending approvals.

## Remote topology
```text
Remote MCP Host
  -> HTTPS and supported MCP authentication
  -> Cloudflare Edge/Access (defense in depth)
  -> Cloudflare Tunnel
  -> 127.0.0.1 local gateway
  -> Streamable HTTP adapter
  -> Shared application core
```
Cloudflare Access is not a replacement for MCP authentication or application authorization. Trust proxy headers only on a specifically configured and verified proxy path. Do not assume every MCP host supports the same OAuth flow.

## Error handling
Use stable categories: authentication failure, permission denied, workspace/path rejected, approval required/expired/rejected/invalidated, resource changed, timeout, output limit, platform failure, and internal error. Return non-sensitive actionable messages; keep protected diagnostics locally.

## Design rules
- No business logic in transport adapters.
- No direct filesystem/process access outside platform services.
- No security decisions based solely on model-supplied arguments.
- No AI approval pathway.
- No shell execution with model-controlled interpolation.
- No public network bind by default.
