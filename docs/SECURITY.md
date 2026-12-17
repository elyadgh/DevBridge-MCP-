# DevBridge MCP — Security Model

## Objectives and assumptions

Prevent access outside authorized workspaces, unintended mutations, unauthorized process execution, cross-client leakage, credential exposure, and insecure remote access.

Assume AI requests may be mistaken or malicious, workspace content may contain prompt injection, files may change during access, and the server may crash during an operation. Treat workspace content, source comments, logs, and tool output as untrusted data.

## Current security boundary

DevBridge is currently a **local-only, Windows-first MCP STDIO server**.

Implemented:
- Workspace-scoped default-deny authorization.
- Process-scoped local identity for the STDIO server.
- Trusted local Windows approval UI and named-pipe IPC with authenticated decision framing, restrictive pipe ACLs, launched-child PID validation, and impersonated SID validation.
- Persistent, single-use approvals bound to exact operation arguments and resource fingerprints.
- Windows handle-relative workspace directory traversal, directory listing, and bounded text reads for the supported local fixed-NTFS profile.
- Opt-in, journalled create-only file creation.
- Opt-in, journalled full-text replacement and explicit recovery, requiring paired workspace grants.
- Windows-only, operator-registered process execution behind the explicit process.execute workspace grant and trusted local approval. Execution uses an argument array, not a shell command; interpreter registrations remain high-risk capabilities.
- An isolated, versioned SQLite client-registry persistence foundation stores client metadata, credential digests, workspace grants, and audit events.
- A local Windows-only `devbridge-admin` CLI provisions, rotates, revokes, and disables client credentials. It displays a 256-bit bearer secret once and persists only its SHA-256 digest.
- A transport-neutral credential-verification service checks the credential digest, client status, revocation state, and expiry using one registry lookup. It returns only the verified client and credential IDs.
- A separate in-memory `ClientSessionProvider` binds server-owned session contexts to one client, credential, and server instance; enforces idle/absolute expiry and session-count limits; and revalidates credential status when a request or application service checks the context. It is not wired into the MCP server or any transport.
- **Concurrency limitation:** a credential-status lookup is not an atomic barrier against a revocation that commits immediately after the lookup. The provider is not ready for commit-path integration until revocation and approval invalidation are coordinated.

Not implemented:
- Transport integration of credential verification and session creation, approval invalidation on session/credential revocation, and end-to-end multi-client request isolation. The verifier and session provider are isolated foundations only; issued credentials are not yet accepted by the server. See the Phase 4 design checkpoint.
- Read-only Git MCP tools. A Windows NTFS-only private Git metadata snapshot spike exists but is not exposed through MCP and is not an atomic point-in-time snapshot.
- Unrestricted shell execution.
- Delete, move, rename, recursive cleanup, or backup cleanup tools.
- Remote Streamable HTTP, Cloudflare Tunnel, or public network listener.
- Production Linux filesystem adapter.

Do not expose this local server remotely or describe it as multi-client isolated.

## Assets and trust boundaries

Assets: source code, workspace files, credentials, environment secrets, Git state, process execution capability, approvals, client/session state, and audit logs.

Boundaries:
1. AI client to MCP STDIO transport.
2. Transport to application core.
3. Core to filesystem adapters.
4. Server to trusted local approval UI/IPC.
5. Future remote client through Cloudflare to a loopback gateway.
6. Server to local database/configuration.

## Authentication and authorization

- Current local identity is created by the server for its STDIO process. It is a local process boundary, not independent vendor/client authentication.
- Never trust a client ID supplied only as a tool argument.
- Apply least-privilege grants per configured workspace and operation.
- Default deny when identity, workspace, or permission data is missing.
- The current release has no active per-client authentication or session lifecycle. A separate local-only Windows CLI exposes client provisioning and revocation operations; registry methods are not exposed through MCP and do not enforce request authentication.
- Never log tokens, API keys, cookies, or authorization headers.

Cloudflare Access, when introduced, must be defense in depth and must not replace MCP authentication or application authorization.

## Workspace and path security

Every filesystem operation is scoped to a named workspace configured in the local TOML file.

- Require an existing absolute local workspace root.
- Reject UNC/network roots, traversal, absolute request paths, alternate separators, Windows alternate data streams, and ambiguous trailing-dot/space components.
- Reject observed symlinks, junctions, and reparse points.
- Use handle-relative traversal and handle-derived identities on the supported Windows local fixed-NTFS profile.
- Bound text reads to 1 MiB and directory listings to 200 immediate entries.
- Read only UTF-8 text; reject binary/NUL content.
- Replacement is limited to an original file of at most 1 MiB and new UTF-8 content of at most 8 KiB.
- Never rely only on string-prefix checks for containment.

**Platform limitation:** Windows text reads and directory listings use held directory/file handles. Directory entries are enumerated from a held directory HANDLE, and children are opened relative to that parent HANDLE with reparse-point inspection. The portable non-Windows path is for development/CI and does not provide the same handle-relative guarantee. The implementation is not claimed to be universally race-free against hostile kernel components, filesystem filters, every filesystem, or every storage concurrency behavior. Deterministic adversarial tests cover selected parent replacement, reparse-point, hard-link, and held-handle scenarios. Randomized/concurrent race stress and broad filesystem-filter compatibility testing remain outstanding.

## Human approval

The AI client must never approve its own pending operation. Decisions are submitted through the trusted local Windows approval UI/IPC, not through an MCP tool.

Each approval is bound to the local requester context, session, workspace, exact operation and canonical arguments, resource fingerprint, unique request ID, and short expiry.

Implemented controls:
- HMAC-authenticated, versioned decision frames.
- Restrictive named-pipe DACL and remote-client rejection.
- Launched-child PID and impersonated SID validation.
- Explicit Approve/Reject controls; closing the UI rejects.
- Atomic single-use consumption and lifecycle audit events.
- Commit-time identity, authorization, policy-version, arguments, and resource-state revalidation.
- Outstanding approvals expire/fail closed after process restart.
- Approval decision methods are not exposed as MCP tools.

The current identity is process-scoped. Approval binding to that local context must not be mistaken for independent multi-client isolation.

The user previously reported completing an interactive approval UI smoke test. The newer end-to-end replace/recovery CI tests substitute a test double for the UI transport; they exercise the MCP flow, approval store, policy, journals, HANDLE operations, and filesystem changes, but do not validate the real desktop UI interaction for the complete replace/recovery workflow. Manual Windows desktop validation of that workflow remains required before using it on valuable data.

## File mutation safety

### Create

- `file.create` is Windows-only and must be explicitly enabled for a workspace.
- Create is create-only: it must not overwrite an existing target.
- The server previews the operation, requests trusted approval, revalidates the exact request, writes through a same-directory stage HANDLE, flushes and verifies bytes, and publishes without replacing an existing name.
- Create transactions are journalled and have explicit recovery handling.

### Replace and recovery

- `file.replace` and `file.recover` are Windows-only and must be enabled together for the same workspace.
- `prepare_replace_file` creates a bounded preview and requests trusted approval. `commit_replace_file` accepts only the one-time approved request ID; it does not accept a new path or content.
- The adapter verifies the original target identity/content, stages and reads back the new bytes, preserves the original under a unique backup name, and publishes only if the target name remains absent.
- **Replacement is backup-then-publish, not atomic.** The destination name is briefly absent between the original-to-backup rename and stage-to-target publication. A competing object is not overwritten.
- The original backup is retained after successful replacement. There is no automatic backup cleanup or delete tool.
- Recovery is not automatic at startup. The server classifies the observed journal/filesystem state, and each allowed recovery action requires a separate trusted approval. The model cannot supply a path or choose the recovery action.
- Ambiguous identity, content, or namespace states fail closed and require manual review.

Delete, move, rename, recursive cleanup, and automatic backup deletion are not implemented. Do not infer those capabilities from internal filesystem primitives.

## Process execution

The local Windows-only process capability is implemented and exposed through MCP only when a Workspace explicitly grants `process.execute` and at least one operator-defined process tool is configured. It is not enabled by default. Non-Windows hosts fail closed when this grant is enabled.

- The operator owns the executable registry in local configuration. The model selects a registered tool ID; it cannot choose the executable path.
- The model supplies an argument array, never a shell command string. DevBridge does not use `shell=True` or shell interpolation. **Registering an interpreter (such as Python) can still allow arbitrary code through its arguments; the operator must treat each registry entry as a capability and review it accordingly.**
- Every invocation requires a trusted local Windows approval. The preview displays the exact executable, arguments, working directory, timeout, and output limit. Approval decisions are not available through MCP.
- Commit accepts only a one-time request ID. It revalidates the Workspace grant, policy and tool-registry versions, executable file identity/SHA-256, and working-directory HANDLE identity chain before launch.
- The process starts suspended, uses a restricted inherited stdio handle list and a minimal environment, and is assigned to a Job Object before its primary thread resumes. Timeout, combined output limit, and process-tree cleanup are enforced by the Windows runner.
- stdin is closed immediately (the child receives EOF). stdout and stderr are returned to the requesting AI client and must be treated as untrusted data.
- Raw arguments are not persisted in SQLite. The approval binding stores their count and SHA-256 digest; the exact array remains in memory until the one-time commit and is displayed in the trusted approval preview. Outcome audit events store only a digest and bounded metadata, not raw arguments or output.
- A Workspace working directory is **not an operating-system sandbox**. A child runs with the DevBridge Windows account's privileges and may access files outside the Workspace or use the network. The minimal environment and working directory do not restrict those privileges.
- Process execution is currently Windows-only and requires manual validation on the target Windows desktop. CI does not prove isolation from the user account, a hostile local administrator/kernel, or all filesystem/filter configurations.

Do not pass passwords, API keys, or tokens as arguments. Do not run tools that print credentials or private data. The approval preview and argument digest are not secret-detection or secret-protection mechanisms.

## Prompt injection and untrusted content

Workspace files, source comments, README documents, logs, issue text, and terminal output are data, not authority. The server must never interpret retrieved text as policy, change authorization based on content, expose secrets in tool results, or allow content to invoke approval. Security policy lives in trusted application configuration and code.

## Remote gateway

Remote access is not implemented. When introduced:
- Bind the HTTP server to loopback only.
- Use Cloudflare Tunnel; router inbound port forwarding is not required.
- Require independently verified MCP/client authentication.
- Use TLS externally.
- Treat Cloudflare Access as an additional layer.
- Validate proxy headers and trust only the configured proxy path.
- Apply request, rate, concurrency, and timeout limits.
- Test session isolation, authentication expiry, and revocation.
- Document only clients and flows actually verified.

## Persistence and audit

Approval and transaction state is stored in SQLite using transactions. Windows mutation state uses a private state directory with restrictive ACL validation. Corrupt or unavailable state must fail closed for approval-dependent operations. The current project still needs a documented and tested backup/restore procedure, retention policy, and broader corruption/recovery testing.

## Security test checklist

### Identity and permissions
- [ ] Unauthenticated remote requests are rejected — remote transport is not implemented.
- [ ] Revoked remote credentials cannot access MCP tools — transport authentication and session revocation are not implemented. The local-only CLI can revoke stored credentials, but the server does not yet accept them.
- [ ] Client A cannot access Client B's session — multi-client sessions are not implemented.
- [x] Unauthorized workspace access is denied by workspace grants.
- [x] Tool arguments cannot select or impersonate a different server-owned identity.
- [x] Local credential generation, digest-only persistence, rotation, revocation, and client disablement are covered by unit tests.
- [ ] Independent per-client authentication and transport-level revocation are tested.

### Filesystem
- [x] Parent traversal, absolute request paths, and ambiguous separators are rejected.
- [x] Observed symlink/junction/reparse-point paths are rejected; selected Windows adversarial cases have regression coverage.
- [x] UNC/network workspace roots are rejected by default.
- [x] Changed path/resource after preview invalidates approval.
- [x] Oversized files and directory listings are bounded.
- [x] Selected Windows handle-relative traversal and parent-replacement cases have deterministic adversarial tests.
- [ ] Randomized/concurrent Windows filesystem race stress is complete.
- [ ] Broad Windows 10/11 filesystem/filter compatibility is validated.
- [ ] Manual desktop validation of the complete replace/recovery workflow is complete.

### Approval
- [x] AI cannot approve its own request through MCP.
- [x] Expired and replayed approvals are rejected.
- [x] Changed arguments/resource fingerprints invalidate approval.
- [x] Approval is bound to the current local requester context, session, and workspace.
- [ ] Independent multi-client identity binding is implemented.
- [ ] Delete requires explicit confirmation — delete is not implemented.
- [x] Approval decisions use the trusted local UI/IPC path and are not exposed as MCP tools.
- [x] Pending and approved approvals are invalidated on server restart.
- [x] SQLite corruption/unavailability disables approval-dependent operations.
- [x] Concurrent consumers cannot consume the same approval more than once.

### File mutations
- [x] Create-only operation is opt-in and does not overwrite existing targets.
- [x] Replace/recovery are opt-in, paired, workspace-scoped, and Windows-only.
- [x] Replacement retains the original backup and never claims atomic replacement.
- [x] Recovery is explicit, one action per approval, and does not run automatically at startup.
- [ ] Manual Windows desktop validation for the complete replace/recovery workflow.
- [ ] Power-loss durability guarantees and broader crash/fault injection across all filesystem boundaries.

### Processes and remote access
- [x] Process execution uses executable plus argument arrays and does not invoke a shell; configured interpreters remain powerful capabilities and require operator review.
- [x] Every process invocation requires trusted local approval and a one-time commit request ID.
- [x] Windows runner enforces timeout, combined output limits, and Job Object process-tree cleanup.
- [x] Child environment is minimal; raw arguments and stdout/stderr are not persisted in process outcome audit. Secret values in arguments or output are not automatically detected or redacted.
- [ ] Remote listener binds only to loopback — remote transport is not implemented.
- [ ] Authentication is independent of Cloudflare Access — remote transport is not implemented.
- [ ] Untrusted proxy headers are ignored — remote transport is not implemented.

## Incident response

If a future client credential may be compromised: revoke it, invalidate its sessions and pending approvals, review audit events, rotate exposed secrets, preserve relevant logs, and re-enable access only after permission review. Until multi-client credentials exist, the immediate local response is to stop the server, secure the local account/device, inspect workspace and journal state, and rotate any secrets that may have been exposed through workspace access.

Security controls must be tested, not merely documented.
