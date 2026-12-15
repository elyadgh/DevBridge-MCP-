# DevBridge MCP — Implementation Plan

## Strategy
Build and validate a secure local-only MVP before remote access. Each phase needs tests and documented limitations before the next phase begins. Do not build the remote gateway, approval UI, and multi-client management all at once.

## Phase 0 — Engineering foundation
- [x] Create Python package layout and pyproject configuration.
- [x] Pin dependencies and document supported versions.
- [x] Add validated configuration loading.
- [x] Add stderr logging with basic credential redaction.
- [x] Add pytest and basic CI.
- [x] Define domain errors and operation result types.
- [x] Add a minimal MCP STDIO server with clean startup/shutdown.

**Merged:** PR #2 is merged into main. The phase-0 CI run completed successfully with 11 tests, including an MCP client subprocess smoke test over STDIO.

## Phase 1 — Workspace registry and read-only tools
- [x] Register workspaces through named TOML tables and validate enabled roots.
- [x] Establish a server-generated process-scoped local STDIO request context (this is a local trust boundary, not vendor/client authentication; see \`docs/PHASE2C_LOCAL_IDENTITY_AND_WORKSPACE_AUTHORIZATION.md\`).
- [x] Implement workspace-scoped path resolution and reject observed symlink/reparse-point components.
- [x] Add \`list_workspaces\`, \`list_directory\`, and \`read_text_file\` MCP tools.
- [x] Enforce a 1 MiB file-read limit, 200-entry directory limit, UTF-8-only text handling, and output bounds.
- [ ] Replace portable Windows path traversal with the native held-handle resolver before treating the local read boundary as hardened.
- [x] Audit allow/deny decisions without logging file contents or user-supplied path strings.

**Security limitation:** The existing portable implementation remains the MCP read path. The native resolver is an isolated Windows-only read-only component and is not wired into the server yet.

## Phase 2 — Approval and safe file mutations

### Phase 2A — Persistent approval foundation
- [x] Define pending/approved/rejected/expired/consumed states plus invalidated terminal state.
- [x] Persist approval records and lifecycle audit events in SQLite transactions.
- [x] Bind requests to client, session, workspace, operation, canonical arguments, and resource fingerprint.
- [x] Enforce short TTL and atomic single-use consumption.
- [x] Expire all pending/approved records on process restart; fail closed on corrupt/unavailable storage.
- [x] Keep approval decision methods out of the MCP tool surface.

### Phase 2B — Trusted approval surface and mutation preview
- [x] Implement the versioned HMAC decision protocol and Windows named-pipe adapter.
- [x] Implement the Tkinter approval UI and internal ApprovalService.
- [x] Add process-scoped local identity and default-deny read-only workspace grants.
- [x] Add bounded create/replace previews, resource fingerprints and pre-commit authorization validation.
- [ ] Run the trusted approval UI smoke test interactively on a Windows desktop.

### Phase 2C — Windows native-handle filesystem boundary

- [x] Add isolated one-component native directory-open spike (PR #13).
- [x] Add a read-only workspace-root resolver that walks from the local drive root using held directory handles and rejects non-fixed/non-NTFS volumes (resolver increment).
- [ ] Add handle-relative leaf-file opening and inspect type, reparse attributes, link count, size and identity from the same handle.
- [ ] Add adversarial tests for root/ancestor rename, replacement and reparse-point swaps.
- [ ] Prove hard-link rejection for regular-file leaves.
- [ ] Validate create-only exclusive staging/publication and process-crash recovery.
- [ ] Resolve replacement-target pinning/oplock semantics; if not proven, keep replace disabled.
- [ ] Run the trusted approval UI smoke test on an interactive Windows desktop.
- [ ] Keep every mutation tool disabled until all applicable security gates pass.

**Current boundary:** The new resolver remains isolated from MCP and approval services. It is read-only and cannot create, replace, move or delete files. Volume profile inspection is path-based before root open; the subsequently held chain is checked for consistent volume identity. Adversarial race coverage and leaf-file/hard-link validation remain incomplete.

## Phase 3 — Controlled process and Git tools
- [ ] Implement process manager behind platform adapter.
- [ ] Require approval for every command.
- [ ] Use argument arrays; avoid shell=True with model-controlled input.
- [ ] Add working-directory, environment, timeout, output, and concurrency controls.
- [ ] Add process-tree termination.
- [ ] Add read-only Git status, diff, and branch inspection.
- [ ] Add separately approved Git mutations only if needed.

## Phase 4 — Multi-client and session isolation
- [ ] Define server-managed client identities.
- [ ] Add per-client credentials and permission policies.
- [ ] Add session lifecycle and revocation.
- [ ] Enforce workspace grants on every operation.
- [ ] Add concurrency and per-client resource limits.
- [ ] Test two or more independent clients.

## Phase 5 — Remote Streamable HTTP
- [ ] Add HTTP transport adapter reusing application services.
- [ ] Select MCP authentication supported by intended hosts.
- [ ] Bind listener to loopback only.
- [ ] Add request/rate limits and safe proxy handling.
- [ ] Test authentication, isolation, expiry, and revocation.

## Phase 6 — Cloudflare Tunnel
- [ ] Document Tunnel to loopback gateway.
- [ ] Add optional Cloudflare Access as defense in depth.
- [ ] Verify TLS and identity handling end to end.
- [ ] Ensure router inbound port forwarding is unnecessary.
- [ ] Test tunnel loss, restart, and credential revocation.

## Phase 7 — Hardening and Linux readiness
- [ ] Complete SECURITY.md checklist.
- [ ] Review dependency vulnerabilities and update policy.
- [ ] Add SQLite backup/restore tests.
- [ ] Harden Windows path and process handling.
- [ ] Implement Linux platform adapter when ready.
- [ ] Run cross-platform tests.
- [ ] Add packaging and installation documentation.

## Engineering workflow
1. Define behavior and threat implications.
2. Define interfaces and error cases.
3. Write allowed- and denied-case tests.
4. Implement the smallest complete vertical slice.
5. Run formatting, static checks, unit, integration, and relevant security tests.
6. Review diffs for scope creep, secrets, and policy bypasses.
7. Update docs and report exactly what was tested.

## Rules for AI coding agents
- Read README and relevant docs before editing.
- Do not silently weaken security requirements.
- Explain dependencies before adding them.
- Do not add unrestricted shell access or AI-controlled approval.
- Never access paths outside the explicitly selected workspace.
- Never claim tests passed unless actually run.
- Keep changes focused and summarize changes with test evidence.
- Ask before destructive repository operations or scope changes.
