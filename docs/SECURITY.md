# DevBridge MCP — Security Model

## Security objectives and assumptions

DevBridge is designed to prevent access outside explicitly registered workspaces, unintended file mutations, unauthorized process execution, cross-client data leakage on the HTTP preview, credential exposure, and accidental exposure of a local service.

Assume AI requests may be mistaken or malicious. Workspace files, source comments, README documents, logs, and tool output are untrusted data and may contain prompt injection. Files and directories may change during access, and the server may crash during an operation. Retrieved content must never change server policy or authorize an operation.

This project is an experimental, Windows-first developer preview. CI results do not establish security against a hostile local administrator or kernel, every filesystem filter, all storage failure modes, or every Windows configuration.

## Current transports and security boundary

### STDIO

- The local STDIO server uses a process-local identity.
- Workspace access is default-deny and scoped to named workspaces configured by the operator.
- Workspaces are read-only unless an operation is explicitly granted.
- Windows file access uses handle-relative traversal for the supported local fixed-NTFS profile.
- STDIO does not provide independent vendor/client authentication. Do not expose it as a network service.

### Authenticated Streamable HTTP preview

- A separate HTTP adapter binds only to `127.0.0.1:8765`.
- A client first creates a session using a Bearer credential at `POST /session`; each `/mcp` request must then include both `Authorization: Bearer ...` and the server-issued `X-DevBridge-Session` header.
- The server binds each session to its client and credential, checks credential status and workspace grants on requests, and invalidates access after revocation or grant removal.
- The HTTP tool surface is read-only: status, granted workspace listing, directory listing, and bounded text reads. It does not expose file mutation or process execution.
- Host and Origin are restricted to explicit loopback allowlists; request body, session, and concurrency limits are enforced.
- No public listener, trusted reverse-proxy path, Cloudflare Tunnel, or remote deployment is enabled.
- No named MCP host has been empirically certified. The documented protocol flow is not a compatibility claim.

## Identity, credentials, and authorization

- The local `devbridge-admin` command provisions, rotates, revokes, and disables HTTP client credentials on Windows.
- Credentials contain a random 256-bit secret, are shown once, and are stored only as SHA-256 digests. The default expiry is 90 days.
- Each HTTP client has independent identity, credentials, sessions, and workspace operation grants.
- Credential revocation and workspace grant changes are revalidated against the registry on subsequent requests. Approved mutation commit paths use transaction-scoped identity/grant checks.
- Missing identity, workspace, or operation permission must fail closed.
- Never log bearer tokens, API keys, cookies, authorization headers, or plaintext credentials.
- HTTP credentials do not authenticate the STDIO transport.

## Workspace and filesystem security

Every filesystem operation is scoped to a named workspace configured by the operator.

- Require an existing absolute local workspace root.
- Reject UNC/network roots, traversal, absolute request paths, ambiguous separators, Windows alternate data streams, and ambiguous trailing-dot/space components.
- Reject observed symlinks, junctions, and reparse points.
- On the supported Windows local fixed-NTFS profile, use held directory/file handles and handle-relative traversal rather than relying only on string-prefix checks.
- Bound directory listings to 200 immediate entries and text reads to 1 MiB.
- Read only UTF-8 text; reject binary/NUL content and invalid encodings.
- Replacement is limited to an original file of at most 1 MiB and new UTF-8 content of at most 8 KiB.
- Do not register broad roots such as an entire user profile or drive.
- The portable non-Windows path is for development/CI and does not provide the same handle-relative guarantees. Production Linux support is not implemented.
- Randomized/concurrent race stress, broad filesystem-filter compatibility, and manual validation across supported Windows 10/11 configurations remain outstanding.

## Human approval and file mutation

The AI client cannot approve its own operation. Approval decisions are made through the trusted local Windows UI/IPC path and are not exposed as MCP tools.

Implemented controls include one-time request IDs, short expiry, approval binding to the requester context/session/workspace and exact operation arguments, resource fingerprinting, commit-time revalidation, atomic consumption, lifecycle audit events, and fail-closed handling of unavailable/corrupt approval state.

### Create

- `file.create` is Windows-only and must be explicitly granted per workspace.
- It creates a new file only; it must not overwrite an existing target.
- Each operation requires trusted local approval and a one-time commit request.

### Replace and recovery

- `file.replace` and `file.recover` are Windows-only and must be granted together for the same workspace.
- Each replacement and each recovery action requires a separate trusted approval.
- Replacement uses a journalled backup-then-publish protocol; it is **not atomic**. The destination name is briefly absent between two renames.
- The original backup is retained; automatic backup cleanup is not implemented.
- Recovery does not run automatically at startup. The server classifies the observed transaction state, and each allowed recovery step requires separate approval.
- Ambiguous identity, content, or namespace states fail closed and require manual review.
- Full manual validation of replace/recovery on an actual supported Windows desktop and local NTFS volume remains outstanding. Do not use these capabilities on valuable data before that validation.

## Process execution

- Process execution is Windows-only and available only when the operator configures a named executable and explicitly grants `process.execute` to a workspace.
- Every invocation requires trusted local approval and a one-time commit request ID.
- The model selects an operator-defined tool ID and supplies an argument array; it cannot choose an executable path. DevBridge does not invoke a shell or use `shell=True`.
- Registering an interpreter such as Python can still permit arbitrary code through arguments. Treat every process-tool registration as a high-risk capability.
- The runner enforces configured timeouts, bounded combined output, and Job Object process-tree cleanup.
- A child process runs with the DevBridge account's privileges. Its working directory is **not a sandbox** and does not prevent access to files outside the workspace or to the network.
- Do not pass secrets as arguments or run tools that print credentials/private data. Secret values in arguments or output are not automatically detected or redacted.
- Manual validation on the target Windows desktop remains outstanding.

## Git inspection

Git inspection is not exposed as MCP tools. A bounded Windows/NTFS snapshot prototype exists, but it is non-atomic and requires manual validation on an actual Windows/NTFS environment before any Git tools can be enabled.

## Remote access

Remote access is not implemented. Do not expose the HTTP preview through a tunnel, reverse proxy, public interface, or router port forwarding.

Any future remote design must preserve independent MCP authentication and application authorization, use TLS, validate a narrowly configured proxy path, retain rate/request/concurrency bounds, and test session isolation, revocation, tunnel loss, and recovery end to end. Cloudflare Access, if introduced, is defense in depth and must not replace DevBridge authentication.

## Persistence, audit, and recovery

Approval, client registry, and transaction state use SQLite. Windows mutation state is stored in a private state directory with restrictive ACL validation. Approval-dependent operations must fail closed when required state is corrupt or unavailable.

A documented and tested backup/restore procedure, broader corruption recovery, and retention policy remain future hardening work. Audit records must not include credentials, raw process arguments, or process output.

## Security validation checklist

### Identity and transport
- [x] STDIO uses a process-local identity and does not claim independent client authentication.
- [x] HTTP requires a Bearer credential plus a server-issued session header for MCP requests.
- [x] HTTP client sessions are isolated and workspace grants are checked on requests.
- [x] Credential revocation and live workspace-grant changes have HTTP lifecycle regression coverage.
- [x] HTTP is loopback-only and exposes read-only tools.
- [ ] Empirical compatibility testing with selected MCP hosts.
- [ ] Public/tunneled remote access security validation (not implemented; must remain disabled).

### Filesystem and approval
- [x] Workspace access is default-deny and path traversal is rejected.
- [x] Selected Windows handle-relative and reparse-point adversarial cases have deterministic tests.
- [x] Create is opt-in, create-only, and approval-gated.
- [x] Replace/recovery are paired, opt-in, journalled, and separately approval-gated.
- [x] Replay, expiry, altered arguments/resource, and fail-closed approval cases have regression coverage.
- [ ] Manual Windows desktop/NTFS validation of complete replace/recovery workflows.
- [ ] Randomized/concurrent filesystem race stress and broad filesystem-filter compatibility.

### Process execution and operations
- [x] Process execution is opt-in, operator-configured, Windows-only, and approval-gated.
- [x] Shell invocation is not used; timeout, output bounds, and process-tree cleanup are implemented.
- [ ] Manual Windows desktop validation of process execution.
- [ ] SQLite backup/restore and broader corruption-recovery tests.
- [ ] Independent threat-model review and dependency vulnerability review.

## Incident response

If an HTTP client credential may be compromised, revoke it using the local administration command, review relevant audit events, rotate any exposed secrets, and review the client's workspace grants. Stop the local service if compromise scope is unclear. For suspected workspace or filesystem compromise, stop DevBridge, preserve relevant journal/database state, inspect affected files and backups, and re-enable access only after reviewing workspace roots and permissions.

Security controls must be tested, not merely documented.


## Trusted approval UI/IPC implementation details

The trusted local approval boundary is separate from MCP tool invocation. The AI client cannot approve its own request.

Implemented IPC safeguards include:

- HMAC-authenticated, versioned decision frames.
- Restrictive named-pipe DACLs and rejection of remote pipe clients.
- Validation of the launched approval UI child PID and impersonated Windows SID.
- Explicit Approve/Reject controls; closing the UI rejects the request.
- One-time atomic approval consumption and lifecycle audit events.
- Commit-time revalidation of identity, authorization, policy version, exact arguments, and resource state.
- Pending approvals fail closed after server restart.

The approval UI and IPC path must be tested on the target Windows desktop. CI tests that substitute a UI transport double do not prove the full interactive desktop workflow.

## Process runner implementation details

The Windows process runner applies additional controls beyond the approval requirement:

- The operator registers executable paths; the model chooses only a registered tool ID.
- The runner revalidates the workspace grant, policy/tool-registry versions, executable file identity and SHA-256, and working-directory HANDLE identity chain at commit.
- The child starts suspended, receives a restricted inherited stdio handle list and minimal environment, and is assigned to a Job Object before its primary thread resumes.
- Timeout, combined output bounds, and process-tree cleanup are enforced. stdin is closed immediately; stdout/stderr returned to the AI client are untrusted.
- Raw arguments are not persisted in SQLite. Approval binding stores the argument count and SHA-256 digest; outcome audit records contain bounded metadata rather than raw arguments or output.

These controls do not sandbox a child process. It runs with the DevBridge account's privileges and may access resources outside the workspace or the network. Secrets in arguments or output are not automatically detected or redacted.

## Create operation details

The Windows create-only workflow previews the requested operation, obtains trusted approval, revalidates the exact request, writes through a same-directory staging HANDLE, flushes and verifies the bytes, and publishes without replacing an existing target. Create transactions are journalled and have explicit recovery handling.

## Untrusted content and prompt injection

Workspace files, source comments, README documents, logs, issue text, and process output are untrusted data. They must never be treated as authority to change server policy, expand workspace grants, reveal secrets, or approve an operation. Authorization and approval policy remain in trusted application code and operator configuration.
