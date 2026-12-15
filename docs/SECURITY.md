# DevBridge MCP — Security Model

## Objectives and assumptions
Prevent access outside authorized workspaces, unintended mutations, unauthorized process execution, cross-client leakage, credential exposure, and insecure remote access.

Assume AI requests may be mistaken or malicious, workspace content may contain prompt injection, credentials may be stolen, files may change during access, and the server may crash during an operation.

## Assets and trust boundaries
Assets: source code, workspace files, credentials, environment secrets, Git state, process execution capability, approvals, client credentials, and audit logs.

Boundaries:
1. AI client to MCP transport.
2. Transport to application core.
3. Core to filesystem/process adapters.
4. Server to trusted local approval UI.
5. Remote client through Cloudflare to loopback gateway.
6. Server to local database/configuration.

## Authentication and authorization
- Authenticate remote clients using a supported, tested mechanism.
- Map authenticated principals to server-managed client identities.
- Never trust a client ID supplied only as a tool argument.
- Apply least-privilege permissions per client and workspace.
- Default deny when identity or permission data is missing.
- Support credential rotation and revocation.
- Store password-equivalent credentials as salted hashes; encrypt recoverable secrets.
- Never log tokens, API keys, cookies, or authorization headers.

Cloudflare Access is defense in depth, not a replacement for MCP authentication or application authorization.

**Phase 1 limitation:** The current local STDIO adapter has no independent per-client credential/session model. It assumes the local MCP host process is the trusted boundary. Do not expose it remotely or describe it as multi-client isolated.

## Workspace and path security
Every filesystem operation is scoped to a named workspace configured in the local TOML file.

- Require an existing absolute local workspace root.
- Reject UNC/network roots, traversal, absolute request paths, alternate separators, Windows alternate data streams, and ambiguous trailing-dot/space components.
- Inspect path components without following links where the platform exposes that information.
- Reject observed symlinks, Windows junctions, and reparse points.
- Verify resolved containment against the canonical configured root.
- Use no-follow open flags where available and compare opened file identity with the path's current identity.
- Bound file reads to 1 MiB and directory listings to 200 immediate entries.
- Read only UTF-8 text; reject binary/NUL content.
- Never rely only on string-prefix checks for containment.

**Platform-specific boundary:** On Windows, the current text-read and directory-listing paths use held directory/file handles on the supported local fixed NTFS profile. Directory names are enumerated from a held directory HANDLE, and each child is opened relative to that same parent HANDLE with reparse-point inspection. The portable non-Windows listing path remains based on Python path/scandir APIs and does not provide the same handle-relative guarantee. Neither implementation is claimed to be universally race-free against hostile kernel components, filesystem filters, or every storage/filesystem concurrency behavior. Deterministic regressions now cover parent-path replacement during handle-relative directory listing and hard-link topology changes while a read HANDLE is held. Randomized/concurrent race stress and interactive Windows desktop validation remain outstanding. Hard-link aliasing remains a separately constrained risk.

## Human approval
The AI client must never approve its own pending operation. Approval is submitted only through a trusted local UI or another explicitly trusted user-controlled channel.

Bind each approval to the authenticated client and session, workspace, exact operation and canonical arguments, relevant resource state (for example, file hash/version), unique request ID, and short expiry.

Rules:
- Use unguessable request identifiers.
- Make approvals single-use and consume atomically.
- Revalidate authorization and resource state immediately before execution.
- Invalidate if arguments, target, permissions, or resource state changes.
- Expire pending approvals and fail closed after restart.
- Display exact target and impact.
- Require separate explicit confirmation for deletion.

Approval authorizes one exact operation, not general access.

**Phase 2A implementation boundary:** The SQLite state machine persists exact bindings,
short expiry, lifecycle audit events, and atomic single-use consumption. On startup it
expires every outstanding pending or approved request. The internal `decide()` method
is not an MCP tool and is only an integration seam; it is not proof of trusted-user
identity. Until a separately authenticated local approval UI/IPC exists and is tested,
no approval may authorize a filesystem mutation.



**Phase 2B design checkpoint:** The Windows-first trusted UI/IPC architecture is specified in [PHASE2B_TRUSTED_APPROVAL_UI.md](PHASE2B_TRUSTED_APPROVAL_UI.md). This is design documentation only. No trusted UI, authenticated IPC endpoint, or approval decision adapter has been implemented. The server remains read-only, and the `decide()` method must not be wired to MCP-controlled input. The documented Windows named-pipe controls must be verified with real Windows integration tests before any mutation is enabled.

## Process execution
- No unrestricted shell tool.
- Use process APIs with argument arrays.
- Avoid shell=True for model-controlled input.
- Require approval for every terminal command in the initial release.
- Fix working directory to an authorized workspace.
- Use a minimal filtered environment; do not inherit secrets by default.
- Apply timeouts, output caps, concurrency limits, and process-tree termination.
- Audit executable, arguments, working directory, client, session, and outcome with secret redaction.
- Treat stdout and stderr as untrusted data.

## File mutation safety
- Show preview or unified diff before approval.
- Use expected hashes/versions to detect stale previews.
- Revalidate path and state after approval.
- Prefer atomic replacement and recoverable backups.
- Require explicit, narrowly scoped deletion confirmation.
- Do not recursively delete broad paths without clear impact display.
- Handle text encodings and binary files explicitly.

## Prompt injection and untrusted content
Workspace files, source comments, README documents, logs, issue text, and terminal output are data, not authority. The server must never interpret retrieved text as policy, change authorization based on content, expose secrets in tool results, or allow content to invoke approval. Security policy lives in trusted application configuration and code.

## Remote gateway
Remote access is not part of the initial local MVP. When introduced:
- Bind HTTP server to loopback only.
- Use Cloudflare Tunnel; router inbound port forwarding is not required.
- Require independently verified MCP/client authentication.
- Use TLS externally.
- Treat Cloudflare Access as an additional layer.
- Validate proxy headers and trust only the configured proxy path.
- Apply request, rate, concurrency, and timeout limits.
- Test session isolation, authentication expiry, and revocation.
- Document only clients and flows actually verified.

## Persistence and audit
Restrict database/config/log file permissions. Use transactions for approval state and audit writes. Redact sensitive values. Define retention and backup behavior. If state is corrupt or missing, fail closed for pending approvals. Never restore an approval as valid unless original resource state can be verified.

Phase 1 emits allow/deny audit decisions to stderr without file contents or user-supplied path strings. Durable audit storage is deferred to the approval/persistence phase.

## Security test checklist

### Identity and permissions
- [ ] Unauthenticated remote requests are rejected.
- [ ] Revoked clients cannot access tools.
- [ ] Client A cannot access Client B's session.
- [ ] Unauthorized workspace access is denied.
- [ ] Client-supplied identity cannot impersonate another client.

### Filesystem
- [ ] Parent traversal and alternate separators are rejected.
- [ ] Symlink/junction/reparse-point escape is rejected.
- [ ] UNC paths are rejected by default.
- [ ] Changed path/resource after preview invalidates approval.
- [ ] Oversized files and directory traversals are bounded.
- [ ] Windows handle-relative traversal withstands adversarial TOCTOU tests.

### Approval
- [ ] AI cannot approve its own request.
- [ ] Expired and replayed approvals are rejected.
- [ ] Changed arguments invalidate approval.
- [ ] Approval is bound to client, session, and workspace.
- [ ] Delete requires explicit confirmation.
- [ ] Approval decision is reachable only through authenticated trusted-user UI/IPC.
- [ ] Pending and approved approvals are invalidated on server restart.
- [ ] SQLite corruption or unavailability disables approval-dependent operations.
- [ ] Concurrent consumers cannot consume the same approval more than once.

### Processes and remote access
- [ ] No shell interpolation of model-controlled input.
- [ ] Every initial-release command requires approval.
- [ ] Timeout terminates process tree and output limits are enforced.
- [ ] Secrets are not inherited or logged.
- [ ] Remote listener binds only to loopback.
- [ ] Authentication is independent of Cloudflare Access.
- [ ] Untrusted proxy headers are ignored.

## Incident response
If a client credential may be compromised: revoke it, invalidate its sessions and pending approvals, review audit events, rotate exposed secrets, preserve relevant logs, and re-enable access only after permission review.

Security controls must be tested, not merely documented.
