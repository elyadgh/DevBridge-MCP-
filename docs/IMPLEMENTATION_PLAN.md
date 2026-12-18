# DevBridge MCP — Implementation Plan

## Delivery strategy

Build and validate the local Windows-first server before introducing multi-client identity or remote access. Process execution is now implemented as a Windows-only, approval-gated, per-Workspace opt-in capability. Each phase must have explicit threat boundaries, denial tests, CI evidence, and documentation. Do not combine remote transport, client authentication, and command execution into one release.

## Current repository status

**Current milestone:** Windows-first local server with an authenticated, loopback-only Streamable HTTP preview.

The repository currently provides:

- MCP STDIO server with workspace discovery, directory listing, and bounded UTF-8 text reads.
- Workspace-level default-deny authorization. Workspaces are read-only unless a mutation grant is explicitly configured.
- Windows handle-relative directory traversal and text reads for the supported local fixed-NTFS profile. Portable non-Windows code is for development/CI and does not claim the same Windows security boundary.
- Trusted local Windows approval UI/IPC, persistent one-time approval records, resource previews/fingerprints, and commit-time revalidation.
- Opt-in file creation using a journalled, create-only staged publication adapter.
- Opt-in full-text UTF-8 file replacement and explicit recovery. These require the paired workspace grants `file.replace` and `file.recover`.

**Not implemented:** read-only Git inspection tools, certification against specific MCP hosts, Cloudflare Tunnel deployment, delete/move operations, and production Linux support. The authenticated HTTP runtime now wires client credentials, session lifecycle, per-request authentication, workspace grants, and shared application services into a loopback-only, read-only Streamable HTTP adapter. STDIO remains a separate process-local transport. Unrestricted shell execution is intentionally not implemented.

**Important replace limitation:** replacement uses backup-then-publish, not atomic replacement. The destination name is briefly absent between two handle-relative no-replace renames. The original backup is retained after successful replacement. Recovery is never automatic at startup; every recovery step requires a separate approval. Do not use this capability for sensitive data until the actual Windows desktop/NTFS workflow has been manually validated.

## Phase 0 — Engineering foundation

- [x] Python 3.12 package, dependency pins, TOML configuration, stderr logging, domain errors, pytest, and CI.
- [x] MCP STDIO server with managed startup/shutdown.

**Status:** Complete. Established in PR #2.

## Phase 1 — Workspace registry and read-only access

- [x] Named workspace registration and root validation.
- [x] Process-scoped local STDIO identity and default-deny workspace grants.
- [x] Workspace-scoped directory listing and bounded UTF-8 text reads.
- [x] Windows handle-relative workspace root, directory enumeration, and leaf-file read path for the supported local fixed-NTFS profile.
- [x] Portable test/development reader and directory-listing path.
- [x] Path traversal, ADS, reparse-point, hard-link, and parent replacement regression coverage.

**Limitations:** The portable non-Windows path does not provide the same handle-relative guarantees. Windows support is not claimed for arbitrary network, removable, virtual, or non-NTFS filesystems. Randomized race stress and broad filesystem-filter compatibility testing remain outstanding.

## Phase 2 — Human approval and constrained file mutations

### Phase 2A — Persistent approval foundation

- [x] SQLite approval state machine with pending, approved, rejected, expired, consumed, and invalidated states.
- [x] Bind approval to process/client context, session, workspace, operation, canonical arguments, resource fingerprint, and expiry.
- [x] Atomic one-time consumption, lifecycle audit events, restart invalidation, and fail-closed storage handling.
- [x] Keep approval decisions out of the MCP tool surface.

### Phase 2B — Trusted local approval surface

- [x] Windows-first Tkinter approval UI and named-pipe IPC protocol.
- [x] HMAC-authenticated decision frames, current-user/SYSTEM pipe ACL, launched-child PID and impersonated SID checks, and explicit Approve/Reject controls.
- [x] Approval application service that binds the exact operation and preview to the trusted decision.
- [x] Manual UI smoke-test script and earlier user-reported interactive smoke test.

**Boundary:** The AI request channel cannot approve itself. The local STDIO identity remains process-scoped and is not independent vendor/client authentication.

### Phase 2C — Handle-anchored create, replace, and recovery

- [x] Commit-time revalidation of identity, workspace grant, policy version, preview, and resource fingerprint.
- [x] Bounded create/replace previews.
- [x] Windows create-only staged publication with a held parent HANDLE, exclusive stage creation, same-handle write/readback verification, flush, and no-replace publication.
- [x] Create transaction journal, recovery classifier/executor, private Windows state directory, and process-interruption regression tests.
- [x] MCP create tools: `prepare_create_file` and `commit_create_file`. Each workspace must explicitly grant `file.create`.
- [x] Windows handle-relative replacement spike and journalled replace adapter.
- [x] Separate replacement journal, recovery observer/classifier/executor, and application service.
- [x] MCP replace/recovery tools: `prepare_replace_file`, `commit_replace_file`, `list_replace_recovery_candidates`, `prepare_file_recovery`, and `commit_file_recovery`.
- [x] Require `file.replace` and `file.recover` together in each enabled workspace. Both are Windows-only and opt-in.
- [x] Replacement approvals bind the preview, resource identity, client/session/workspace, and policy state; commit accepts only a one-time request ID.
- [x] Recovery action is derived by the server from journal and HANDLE observations. The model supplies a transaction ID for preparation and a request ID for commit; it cannot choose a filesystem path or recovery action.
- [x] Recovery candidate listing is restricted to the authorized workspace.
- [x] No automatic startup recovery. Recovery proceeds one separately approved action at a time.
- [x] Retain the original backup after successful replacement; no backup cleanup/delete tool is exposed.
- [x] Add Windows MCP end-to-end tests for replacement, retained backup, approval replay rejection, restart without automatic recovery, and separately approved recovery steps.
- [x] Update English/Persian README and opt-in documentation.

**Merged checkpoint:** PR #46 merged to `main` as commit `2c74b1a9766667923bb3a533125f841460aa4376`. Both PR CI and the post-merge main CI for this exact commit completed successfully on Windows and Ubuntu.

**Safety boundary and remaining validation:**

- Replacement is backup-then-publish, not atomic. There is a brief interval in which the target name is absent. A competing object at the target name is not overwritten.
- The original backup is retained. Recovery only handles exact, observed transaction identities and requires a new trusted approval for each state transition.
- The end-to-end tests replace the trusted UI transport with a test double; they exercise MCP, policy, approval storage, journals, Windows HANDLE operations, and filesystem transitions. They do not prove the real interactive desktop UI workflow.
- A fresh manual test on the actual supported Windows desktop and local NTFS volume is still required before enabling `file.replace` for valuable data. Test both a normal replacement and an interrupted transaction in a disposable workspace.
- CI does not establish power-loss durability, universal NTFS behavior, third-party filesystem filter compatibility, or resistance to a hostile kernel/local administrator.
- Do not add delete, move, rename, or automatic backup cleanup until their own design, journal, recovery, and adversarial test gates are complete.

**Acceptance:** AI cannot approve itself; stale, replayed, altered, cross-context, or expired approvals fail; file mutations are workspace-scoped and HANDLE-anchored; no unrelated object is overwritten or deleted during recovery; unsupported states fail closed.

## Phase 3 — Controlled process execution and Git inspection

- [x] Define and implement the Windows-first process-execution threat model, approval contract, suspended-launch protocol, Job Object lifecycle, and test gates (process tools are opt-in per Workspace). See [English design](PHASE3_CONTROLLED_PROCESS_EXECUTION_DESIGN.md) and [Persian design](PHASE3_CONTROLLED_PROCESS_EXECUTION_DESIGN.fa.md), plus the [bounded stdio spike](PHASE3_WINDOWS_PROCESS_STDIO_SPIKE.md) and [combined launch spike](PHASE3_WINDOWS_PROCESS_COMBINED_LAUNCH.md), plus the [approval-bound process service foundation](PHASE3_PROCESS_APPROVAL_SERVICE.md).
- [x] Add an isolated Windows spike for pinned executable HANDLE/hash, suspended process creation, image identity verification, Job Object assignment, timeout, and descendant cleanup. PR #48 CI: Windows 504 passed, 4 skipped; Ubuntu passed. The spike is not wired to MCP.
- [x] Add a separate bounded stdio spike using STARTUPINFOEX and a restricted inherited-handle list, concurrent stdout/stderr readers, a combined output cap, EOF on stdin, timeout termination, and Job Object descendant cleanup. PR #49 CI: Windows 513 passed, 4 skipped; Ubuntu passed. This is still not wired to MCP.
- [x] Add a workspace-relative Windows working-directory pin that holds the full directory HANDLE chain with delete sharing denied and exposes the volume/file-ID chain for prepare/commit comparison. PR #50 CI: Windows 524 passed, 4 skipped; Ubuntu passed.
- [x] Combine pinned executable verification, pinned workspace cwd, suspended process creation, restricted stdio inheritance, bounded concurrent output capture, timeout, and Job Object descendant cleanup in one isolated Windows spike. PR #51 and post-merge main CI: Windows 538 passed, 4 skipped; Ubuntu 377 passed, 165 skipped. Commit `37988735d6487af1510babb35a86d7a34e168150`.
- [x] Add the operator-owned process tool registry, approval-bound internal application service, exact executable/cwd revalidation, and redacted process outcome audit. PR #52 CI: Windows 591 passed, 4 skipped; Ubuntu 426 passed, 169 skipped. This milestone does not register MCP tools; server integration and Windows MCP end-to-end tests remain next.
- [x] Integrate prepare/commit process tools into server composition behind the explicit process.execute workspace grant; add a Windows MCP end-to-end test using a harmless Python invocation. PR #53 CI: Windows 600 passed, 5 skipped; Ubuntu 435 passed, 170 skipped. Post-merge main CI is being checked.
- [x] Implement the trusted-approval workflow for every process request; MCP prepare/commit tools are registered only behind the explicit per-workspace process.execute grant (PR #53).
- [x] Bind a configured executable plus an exact argument array; do not interpolate model-controlled values into a shell command and never use `shell=True`.
- [x] Bind and revalidate the working directory inside an explicitly authorized workspace.
- [x] Use the existing minimal child environment; do not inherit the full server environment.
- [x] Enforce timeout, combined output-size, Job Object process-tree termination, and one-active-process-per-service limits.
- [x] Audit executable identity/hash, workspace/current-directory binding, approval state, argument count/digest, process outcome, and timing. Raw arguments and stdout/stderr are not persisted in outcome records; raw arguments remain memory-only until one-time commit.
- [ ] Complete validation of the Windows handle-relative Git snapshot prototype with manual NTFS tests; adversarial Windows/Ubuntu CI passed in PR #66 and post-merge main CI (Windows: 662 passed, 6 skipped; Ubuntu: 478 passed, 190 skipped). See [English snapshot design](PHASE3_HANDLE_RELATIVE_GIT_SNAPSHOT.md) and [Persian snapshot design](PHASE3_HANDLE_RELATIVE_GIT_SNAPSHOT.fa.md). The prototype is Windows-only, private, bounded, non-atomic, and not exposed through MCP. Only after the manual snapshot gate passes may read-only status/diff/branch/log be implemented using the [English Git design](PHASE3_READ_ONLY_GIT_INSPECTION_DESIGN.md) and [Persian Git design](PHASE3_READ_ONLY_GIT_INSPECTION_DESIGN.fa.md).
- [ ] Add separately approved Git mutations only if a concrete use case requires them.

**Acceptance:** No unrestricted shell tool; approval shows exact executable, arguments, and working directory; timeouts/output limits and process-tree termination are tested.

## Phase 4 — Multi-client and session isolation

- [x] Define the server-owned client identity, credential lifecycle, session binding, per-client workspace grants, approval invalidation, and revocation threat model. See [English design](PHASE4_MULTI_CLIENT_IDENTITY_DESIGN.md) and [Persian design](PHASE4_MULTI_CLIENT_IDENTITY_DESIGN.fa.md).
- [x] Define and persist the versioned client/credential/grant data model with fail-closed schema-version checks and migration tests. The SQLite registry stores credential digests only and is used by the authenticated HTTP runtime.
- [x] Add local-only credential generation and CLI provisioning/rotation/revocation/disablement. Tokens are shown once, expire after 90 days by default, and are accepted only by the authenticated HTTP transport.
- [x] Implement and integrate bearer verification at the HTTP transport boundary. Every `/mcp` request validates the active client, credential digest, revocation, expiry, and the bound DevBridge session.
- [x] Implement and integrate server-owned sessions with client/credential binding, idle and absolute expiry, per-client/global caps, restart invalidation, and credential revalidation.
- [x] Add a SQLite transaction-scoped active-identity commit lease primitive with cross-process revocation serialization tests.
- [x] Extend the identity commit lease to recheck the exact current per-client workspace operation grant in the same SQLite write transaction. PR #80 wires this lease into approved create, replace, process-execution, and replacement-recovery commit paths for authenticated contexts.
- [x] Invalidate pending and approved requests bound to an exact session when that session is closed; if approval cleanup fails, the session remains closed and cannot commit.
- [x] Integrate the lease around approved create/replace commits, including approval consumption and the journalled filesystem side effect; local shutdown and client-session closure are serialized with in-flight commits.
- [x] Coordinate credential revocation with transactional invalidation of pending/approved requests, current-process session eviction, and registry-backed commit-time revalidation. Other processes reject stale in-memory sessions on next use.
- [x] Add an optional fail-closed dynamic client-grant source to `WorkspacePolicy` and a `RegistryWorkspaceGrantProvider` backed by `ClientRegistryStore`; the authenticated HTTP runtime uses current grants for every tool call.
- [x] Enforce client/workspace grants in shared application services and authenticated HTTP read-only tools. The HTTP transport intentionally does not expose mutation or process-execution tools.
- [x] Add concurrency and per-client resource limits. The session provider enforces global and per-client caps; PR #81 adds a concurrent session-creation regression test proving the per-client cap cannot be exceeded under contention.
- [x] Test simultaneous clients, cross-client denial, credential revocation, and immediate workspace-grant removal through the live HTTP middleware. PR #81 covers multi-client isolation; the additional HTTP lifecycle tests are added in this change.

**Acceptance:** Clients cannot impersonate each other or read each other's sessions; credential revocation invalidates existing sessions; grant removal takes effect for an already-connected client on its next request. The HTTP transport remains read-only.

## Alpha release target (0.1.0a1)

The first public Alpha is a Windows-first experimental developer preview, not a production security release. Keep the scope limited to local STDIO workspace access and the separately documented loopback-only, read-only HTTP preview. Do not enable Git tools, Cloudflare Tunnel, public listeners, production Linux, or unverified MCP host integrations.

Alpha release gates:

- [ ] Confirm the package builds from a clean Python 3.12 environment and that the published version is a PEP 440 pre-release.
- [ ] Verify fresh-install and first-run configuration instructions on Windows; if manual Windows validation is unavailable, label the release experimental and state that the workflow has not been manually verified.
- [ ] Ensure README, Persian README, security model, implementation status, and release notes agree on the implemented transports and limitations.
- [ ] Require successful Windows and Ubuntu CI on the exact release commit.
- [ ] Explicitly warn that replace/recovery and process execution are Windows-only, opt-in, approval-gated, and still require manual desktop validation; process execution is not sandboxed and replacement is not atomic.
- [ ] Publish a GitHub pre-release with installation instructions, supported Python version, scope, known limitations, and a clear no-production-use warning.

After Alpha, pause feature development. Beta work resumes only when Windows/NTFS manual validation, host compatibility testing, security hardening, and packaging/upgrade work can be completed.

## Phase 5 — Authenticated Streamable HTTP preview

- [x] Add a separate Streamable HTTP transport adapter reusing the shared application services; preserve the existing STDIO composition.
- [ ] Select and empirically test an authentication flow supported by each intended MCP host. No named host is certified yet; the adapter requires a Bearer-authenticated `POST /session` exchange and both Bearer and `X-DevBridge-Session` headers on every `/mcp` request.
- [x] Bind the gateway to `127.0.0.1` only.
- [x] Add request-body, session, and concurrency bounds; validate Host and Origin against explicit loopback allowlists. No trusted reverse-proxy path is enabled.
- [x] Add integration coverage for authentication failures, duplicate credentials, session isolation, cross-client denial, session closure, malformed Host/Origin, and the read-only tool surface. Host-level expiry/revocation interoperability remains to be verified with supported clients.
- [x] Document the exact protocol requirements and explicitly state that no MCP host compatibility is certified.

**Acceptance:** Local STDIO remains unchanged; HTTP requests use the shared authorization/application services; the listener cannot bind to a public interface by default. This phase is implemented as a local preview, not a public remote deployment.

## Phase 6 — Cloudflare Tunnel

- [ ] Document Tunnel routing to the loopback gateway.
- [ ] Add optional Cloudflare Access as defense in depth, not as a replacement for MCP authentication.
- [ ] Verify TLS, identity, and trusted proxy handling end to end.
- [ ] Ensure router inbound port forwarding is unnecessary.
- [ ] Test tunnel loss, restart, credential revocation, and recovery.
- [ ] Document monitoring and secret provisioning without committing credentials.

**Acceptance:** Gateway is reachable only through the intended tunnel/proxy; MCP authentication remains independently enforced; tunnel failure cannot weaken local authorization.

## Phase 7 — Hardening, packaging, and Linux readiness

- [ ] Complete the security checklist and perform an independent threat-model review.
- [ ] Review dependency vulnerabilities and define an update policy.
- [ ] Add SQLite backup/restore and corruption recovery tests.
- [ ] Add randomized/concurrent Windows filesystem race stress tests.
- [ ] Validate supported Windows 10/11 desktop and NTFS configurations.
- [ ] Implement a Linux platform adapter only after the security model is defined for Linux.
- [ ] Add packaging, installation, upgrade, and uninstall documentation.
- [ ] Run and publish cross-platform CI.

**Acceptance:** Security controls are tested; backups/restores are tested; OS-specific code is isolated; Linux support is claimed only after its runtime and CI are validated.

## Milestones

| Milestone | Deliverable | Status |
|---|---|---|
| M0 | Reproducible Python project and minimal STDIO server | Complete |
| M1 | Workspace registry and bounded read-only access | Complete |
| M2 | Trusted approval and opt-in create/replace/recovery | Implemented; manual replace/recovery desktop validation remains |
| M3 | Controlled process execution and Git inspection | Windows process execution is implemented behind trusted approval and per-workspace opt-in; security hardening/manual validation and read-only Git inspection remain |
| M4 | Multi-client/session isolation | Implemented in the authenticated HTTP runtime; client credentials, server-issued sessions, per-request authentication, live workspace grants, revocation, commit leases, and cross-client isolation have regression coverage |
| M5 | Authenticated loopback HTTP preview | Implemented; MCP-host compatibility certification remains |
| M6 | Cloudflare Tunnel deployment | Not started |
| M7 | Security hardening and Linux readiness | Not started |

## Engineering workflow

1. Define behavior, threat implications, and explicit non-goals.
2. Define interfaces, invariants, and failure states.
3. Write allow/deny, replay, race, crash, and recovery tests.
4. Implement the smallest complete vertical slice.
5. Run formatting, static checks, unit, integration, and relevant security tests.
6. Review diffs for policy bypasses, unbounded behavior, secrets, and scope creep.
7. Update English/Persian docs and report only observed test evidence.

## Rules for AI coding agents

- Read README and relevant design/security docs before editing.
- Do not weaken security requirements silently.
- Explain new dependencies before adding them.
- Never add unrestricted shell execution or AI-controlled approval.
- Never access paths outside the explicitly authorized workspace.
- Never claim tests passed unless the exact CI/local run was observed.
- Keep changes focused and document limitations.
- Destructive repository operations require explicit authorization.
