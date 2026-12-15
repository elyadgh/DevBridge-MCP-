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
- [x] Establish a server-generated process-scoped local STDIO request context (this is a local trust boundary, not vendor/client authentication; see `docs/PHASE2C_LOCAL_IDENTITY_AND_WORKSPACE_AUTHORIZATION.md`).
- [x] Implement workspace-scoped path resolution and reject observed symlink/reparse-point components.
- [x] Add `list_workspaces`, `list_directory`, and `read_text_file` MCP tools.
- [x] Enforce a 1 MiB file-read limit, 200-entry directory limit, UTF-8-only text handling, and output bounds.
- [x] Reject traversal, absolute paths, alternate separators, UNC roots, Windows alternate data streams, and ambiguous trailing-dot/space components.
- [ ] Wire the isolated native held-handle resolver into the Windows read-only MCP path after leaf-file and race validation.
- [x] Audit allow/deny decisions without logging file contents or user-supplied path strings.
- [ ] Validate CI on Linux and Windows and review Windows junction/reparse behavior.

**Scope boundary:** No file mutation, approval workflow, process execution, Git command execution, remote HTTP listener, or Cloudflare integration is included. Workspace registration is configuration-backed; no UI for adding roots exists yet.

**Security limitation:** The portable implementation performs component checks, uses no-follow flags where available, and verifies opened file identity. It cannot guarantee race-free, handle-relative traversal on every Windows filesystem. Treat this as a read-only development milestone, not a fully hardened boundary against a hostile local process. See SECURITY.md.

## Phase 2 — Approval and safe file mutations

### Phase 2A — Persistent approval foundation (this PR)
- [x] Define pending/approved/rejected/expired/consumed states plus invalidated terminal state.
- [x] Persist approval records and lifecycle audit events in SQLite transactions.
- [x] Bind requests to client, session, workspace, operation, canonical arguments, and resource fingerprint.
- [x] Enforce short TTL and atomic single-use consumption.
- [x] Expire all pending/approved records on process restart; fail closed on corrupt/unavailable storage.
- [x] Add negative tests for replay, expiry, changed arguments/resource fingerprint, cross-session/client, and restart.
- [x] Keep approval decision methods out of the MCP tool surface.

**Scope boundary:** No trusted UI, authenticated approval IPC, mutation tools, preview/diff, process execution, or multi-client identity provider is included. The internal decision method is only an integration seam and is not itself a trusted-user boundary.

### Phase 2B — Trusted approval surface and mutation preview
- [x] Define the Windows-first trusted UI/IPC threat model and protocol boundary in `docs/PHASE2B_TRUSTED_APPROVAL_UI.md`.
- [x] Implement the platform-independent versioned HMAC decision protocol and strict frame validation.
- [x] Add a Windows-first named-pipe adapter with explicit current-user/SYSTEM DACL, one instance, message mode, remote-client rejection flag, launched-child PID check, and impersonated SID check.
- [x] Add a separate Tkinter child UI with explicit Approve/Reject controls, expiry countdown, plain-text operation details, and close-window rejection behavior.
- [x] Add an internal `ApprovalService` that persists exact request bindings and invokes the trusted UI adapter.
- [x] Add Windows-only real named-pipe integration tests for DACL, PID, and SID checks.
- [x] Complete Windows and Ubuntu CI for the current implementation branch (Ubuntu: 79 passed, 3 Windows-only skips; Windows: 82 passed).
- [x] Add a manual Windows desktop smoke-test script that performs no filesystem/process operation.
- [x] User reports completing the Tkinter smoke test interactively on Windows, including the decision paths; this remains user-reported and has not been independently observed in CI.
- [x] Wire the trusted UI adapter through the internal `ApprovalService`; do not register an MCP approval tool.
- [x] Add a server-managed process-scoped local identity provider and enforce explicit read-only workspace grants with a default-deny policy. Per-client authentication remains deferred to Phase 4.
- [x] Compute bounded create/replace previews and resource fingerprints from actual workspace resources in the application layer (preview-only; no writes).
- [x] Add a platform-independent pre-commit gate that revalidates identity, workspace authorization, policy version, and resource fingerprint, then consumes the exact approval. This is not race-free filesystem commit protection.

**Current boundary:** The protocol, Windows IPC adapter, Tkinter UI child, internal `ApprovalService`, process-scoped local STDIO identity, default-deny read-only workspace policy, and read-only preview/fingerprint services are implemented. Prepared create/replace previews can be bound to an approval record, but no mutation is executed and no new MCP tool is registered. This is not authenticated vendor identity or multi-client isolation. Fingerprints detect observed state changes but do not eliminate TOCTOU races at a future commit boundary. The user reports completing the interactive Windows desktop smoke test; this is user-reported and has not been independently observed in CI.

### Phase 2C — Windows native-handle spike in progress; mutations remain disabled

- [x] Add commit-time authorization/policy/resource revalidation and exact approval consumption (PR #11).
- [x] Add read-only resource fingerprinting and bounded create/replace preview generation; bind prepared material into the internal approval service.
- [x] Document the Windows handle-relative filesystem adapter design and security gates (PR #12).
- [x] Add an isolated, read-only Windows native API spike for one-component relative directory opens, handle-derived file IDs, reparse rejection and deterministic handle closure.
- [x] Validate the native spike in Windows CI and inspect actual Windows results; PR #15 CI: Windows 184 passed; Ubuntu 168 passed, 16 Windows-only skips.
- [x] Add a read-only held-handle workspace-root component walker and fixed-NTFS profile gate (PR #14; isolated, not wired into MCP).
- [x] Route Windows directory listing through NtQueryDirectoryFile on a held directory HANDLE and classify each child through a relative open with FILE_OPEN_REPARSE_POINT (PR #21 merged; post-merge Windows and Ubuntu CI succeeded).
- [x] Add handle-relative leaf-file opening and regular-file hard-link checks (PR #15; read-only and isolated from MCP).
- [x] Validate deterministic adversarial parent-directory replacement and reparse-point swap regressions added in PR #16 (Windows CI: 187 passed; Ubuntu: 168 passed, 19 Windows-only skips).
- [x] Add deterministic directory-path replacement and held-read-handle hard-link topology regressions (PR #22; Windows CI: 237 passed, 1 skipped; Ubuntu: 205 passed, 33 skipped). PR #22 merged to main; post-merge Windows and Ubuntu CI both succeeded.
- [x] Bind create previews to the exact Windows parent-directory HANDLE identity chain and revalidate it before any create publication (PR #23 merged; Windows and Ubuntu CI succeeded).
- [ ] Resolve and test the exact replacement-target pinning strategy (including sharing/oplock behavior); if not proven, keep replace disabled.
- [ ] Complete process-crash recovery, orphan-stage reconciliation, and interruption tests before MCP create integration.
- [ ] Add recovery/backup behavior and crash-interruption tests with precisely scoped durability claims.
- [x] User reports completing the trusted approval UI smoke test on an interactive Windows desktop; this is user-reported, not independently verified by CI.
- [ ] Keep all mutation tools disabled until every relevant security gate passes.

**Current boundary:** Windows MCP text reads and directory listings now use the handle-relative workspace resolver on the supported local fixed NTFS profile. Directory names are enumerated with NtQueryDirectoryFile against the held directory HANDLE; each child is opened relative to that same parent handle with FILE_OPEN_REPARSE_POINT for metadata classification. FILE_LIST_DIRECTORY access is requested only for the listing operation; text reads retain the narrower directory access mask. The portable non-Windows listing path remains path/scandir based and does not provide the same handle-relative guarantee. No file mutation, process execution, or remote transport is enabled. PR #21 adds native directory-listing integration and parser tests; its post-merge Windows and Ubuntu CI succeeded. PR #22 adds deterministic Windows regressions for directory-path replacement during listing and hard-link topology changes while a read HANDLE is held; its PR CI and post-merge main CI succeeded. The user reports completing the manual Windows smoke tests. Randomized/concurrent race stress remains outstanding; see the latest PR checkpoints for user-reported manual validation. See docs/PHASE2C_WINDOWS_FILESYSTEM_ADAPTER_DESIGN.md and docs/PHASE2C_WINDOWS_HANDLE_DIRECTORY_LISTING.md.

Acceptance: AI cannot approve its own request; replayed, expired, altered, cross-session, or stale approvals are rejected; mutations require valid trusted-user approval; the filesystem commit must be anchored to held directory/object handles; interrupted writes do not silently corrupt files; unsupported semantics fail closed.

## Phase 3 — Controlled process and Git tools
- [ ] Implement process manager behind platform adapter.
- [ ] Require approval for every command.
- [ ] Use argument arrays; avoid shell=True with model-controlled input.
- [ ] Add working-directory, environment, timeout, output, and concurrency controls.
- [ ] Add process-tree termination.
- [ ] Add read-only Git status, diff, and branch inspection.
- [ ] Add separately approved Git mutations only if needed.
- [ ] Treat test commands as approved process executions.

Acceptance: no unrestricted shell tool; approval shows executable, arguments, and working directory; timeouts/output limits enforced; operations audited.

## Phase 4 — Multi-client and session isolation
- [ ] Define server-managed client identities.
- [ ] Add per-client credentials and permission policies.
- [ ] Add session lifecycle and revocation.
- [ ] Enforce workspace grants on every operation.
- [ ] Add concurrency and per-client resource limits.
- [ ] Test two or more independent clients.

Acceptance: clients cannot impersonate each other or read each other's sessions; revocation invalidates access and pending approvals; permissions enforced in shared services.

## Phase 5 — Remote Streamable HTTP
- [ ] Add HTTP transport adapter reusing application services.
- [ ] Select MCP authentication supported by intended hosts.
- [ ] Bind listener to loopback only.
- [ ] Add request/rate limits and safe proxy handling.
- [ ] Test authentication, isolation, expiry, and revocation.
- [ ] Document only verified client/auth combinations.

Acceptance: local STDIO unchanged; remote requests pass the same authorization and approval checks; no public interface binding; unsupported combinations documented.

## Phase 6 — Cloudflare Tunnel
- [ ] Document Tunnel to loopback gateway.
- [ ] Add optional Cloudflare Access as defense in depth.
- [ ] Verify TLS and identity handling end to end.
- [ ] Ensure router inbound port forwarding is unnecessary.
- [ ] Test tunnel loss, restart, and credential revocation.
- [ ] Document monitoring and recovery.

Acceptance: gateway reachable only through intended tunnel/proxy; MCP auth independently enforced; tunnel failure does not weaken local authorization; no secrets committed.

## Phase 7 — Hardening and Linux readiness
- [ ] Complete SECURITY.md checklist.
- [ ] Review dependency vulnerabilities and update policy.
- [ ] Add SQLite backup/restore tests.
- [ ] Harden Windows path and process handling.
- [ ] Implement Linux platform adapter when ready.
- [ ] Run cross-platform tests.
- [ ] Add packaging and installation documentation.

Acceptance: security tests pass; backup/restore tested; OS-specific code isolated; Linux support claimed only after runtime and CI validation.

## Milestones
| Milestone | Deliverable |
|---|---|
| M0 | Reproducible Python project and minimal STDIO server |
| M1 | Workspace registry and bounded read-only file access |
| M2 | Human approval and safe file mutation |
| M3 | Controlled process execution and Git inspection |
| M4 | Multi-client/session isolation |
| M5 | Remote HTTP transport |
| M6 | Cloudflare Tunnel deployment |
| M7 | Security hardening and Linux readiness |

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


### PR #14 — Read-only workspace-root handle resolver (open draft)

- Starts at the local drive root and opens every configured root component relative to the previous held directory handle.
- Retains the full handle chain and verifies volume-serial consistency.
- Requires a local fixed NTFS drive profile; rejects UNC/device, drive-relative, forward-slash, empty, traversal, ADS, reserved-name and reparse-point paths.
- Remains isolated from MCP and approval services; no leaf-file opens or mutations.
- Volume profile inspection is path-based before root-handle acquisition; adversarial rename/reparse-swap tests remain outstanding.
- Windows approval UI manual smoke test remains outstanding.


### PR #17 — Bounded content reads from the held Windows file handle

- [x] Add a bounded byte-range read API using `NtReadFile` with explicit offsets against the already-open leaf HANDLE; no path reopen and no shared file-pointer dependence.
- [x] Enforce a 1 MiB total file policy and 64 KiB maximum per native read.
- [x] Use read-only sharing to deny ordinary concurrent write/delete opens while the leaf handle is held; fail closed when an incompatible writer is already open.
- [x] Recheck handle-derived identity, size, and link count before and after each read; discard data if observed metadata changes.
- [x] Validate native read and sharing behavior in CI (Windows: 196 passed; Ubuntu: 168 passed, 28 Windows-only skips).
- [ ] Decide whether a higher layer needs a stronger snapshot contract before any MCP exposure.
- [ ] Keep content reading isolated from MCP until application-layer authorization, UTF-8 decoding, and bounded-output integration are reviewed.

**Current boundary:** The native leaf spike can return bounded bytes from its existing held file handle. PR #17 CI completed successfully (Windows: 196 passed; Ubuntu: 168 passed, 28 Windows-only skips). This is not an immutable snapshot guarantee and is not connected to MCP or approval services. Ordinary write/delete opens are blocked by the read handle's share mode, but mapped-section and filesystem-filter behavior is outside the current proof. No mutations are implemented.


### PR #18 — Shared Windows native API declarations and ABI validation

- [x] Centralize ctypes structures, NTSTATUS constants, Win32/NTDLL signatures, handle-information queries, file identity extraction, and path-component validation in `windows_native_api.py`.
- [x] Replace private cross-module ctypes structure imports in the leaf reader with named shared declarations.
- [x] Route resolver volume checks through the shared native API loader.
- [x] Add Windows ABI structure-size checks for 32-bit and 64-bit pointer layouts and portable path-validation tests.
- [ ] Validate the final PR on Windows and Ubuntu CI before merge.

**Current boundary:** This is an internal refactor and ABI guard only. It adds no MCP tool, no UTF-8 service, no approval integration, and no file mutation. The native filesystem spike remains experimental and Windows-only.


### PR #19 — Authorized bounded UTF-8 text-read application service

- [x] Add a transport-independent text-read service that requires the server-owned request context and an explicit `FILE_READ` workspace grant before filesystem access.
- [x] Add a Windows reader that opens the workspace through held directory handles and reads the same leaf HANDLE using bounded `NtReadFile` calls.
- [x] Re-query metadata from the held leaf HANDLE after the complete read; reject short reads and observed metadata changes.
- [x] Align portable and Windows path-component validation, including Windows reserved device names.
- [x] Add a portable descriptor-based reader for Linux CI and development; it is not the Windows security boundary.
- [x] Enforce 1 MiB encoded size, 64 KiB native read chunks, strict UTF-8, NUL rejection, and an independent decoded-character limit.
- [x] Reject short Windows reads instead of returning partial text as success.
- [ ] Validate Windows and Ubuntu CI before merge.
- [ ] Review the Windows reader against manual desktop behavior before MCP registration.

**Boundary:** no MCP tool registration, no file mutation, no approval consumption, and no remote transport in this PR.


### PR #25 — Windows create-only staged publication (isolated adapter)

- [x] Add an isolated create-only adapter for local fixed NTFS using a held parent HANDLE chain.
- [x] Bind commit to the exact parent identity chain produced by the PR #23 preview binding.
- [x] Create a random same-directory staging object with exclusive FILE_CREATE; never open or truncate an existing name.
- [x] Write through the held file HANDLE, flush, read back exact approved bytes, and verify handle-derived identity and metadata.
- [x] Publish using NtSetInformationFile(FileRenameInformation) with the held parent HANDLE and ReplaceIfExists=FALSE; the equivalent SetFileInformationByHandle call returned ERROR_INVALID_PARAMETER for a non-null RootDirectory on the Windows CI runner.
- [x] Deny delete sharing on renameable parent directory handles during the bounded publication operation.
- [x] Add Windows integration tests for create success, nesting, existing-target preservation, stale parent identity, injected write/flush failures, target-creation race, and directory rename denial.
- [ ] Add bounded transaction journaling, orphan-stage detection, and startup recovery. A process termination can still leave a random stage file.
- [ ] Add process-interruption tests and validate Windows 10/11 behavior under ACL, sharing, and concurrent-creator scenarios.
- [ ] Only after recovery and review, integrate with CommitValidationService and a trusted approval request, then register one create-only MCP tool.

**Boundary:** The adapter is isolated from MCP and approval consumption. It does not expose a create tool and does not activate any filesystem mutation for clients. Random stage names may briefly appear in directory listings, and read sharing currently permits a local process to read a stage object while it is being written. Process-crash recovery is not implemented. Replace, move, delete, process execution, and remote access remain disabled.




### PR #26 — Create transaction journal and pure recovery classification

- [x] Add a bounded SQLite journal with PREPARING, STAGED, READY, PUBLISHED, ABORTED, and RECOVERY_REQUIRED states.
- [x] Persist the parent identity chain, random stage name, exact stage file identity, approved content digest, and byte count; never persist file content or approval tokens.
- [x] Enforce atomic transitions, audit events, a 4,096-record limit, and a 128-unresolved-transaction limit.
- [x] Require a same-volume stage identity, exact target identity for publication, and exact cleanup/target checks before post-stage abort.
- [x] Add a pure recovery classifier that never deletes, writes, replays, or consumes approvals; incomplete handle lookups are distinct from confirmed absence.
- [x] Add English and Persian recovery documentation.
- [ ] Implement a Windows recovery executor that enumerates/opens stage and target names relative to held parent HANDLEs and deletes only an exact identity match.
- [ ] Add process-interruption injection tests around each journal and filesystem boundary.
- [ ] Review Windows state-directory ACL provisioning before production journal use.
- [ ] Only after these gates, integrate journal transitions into the create-only adapter and then the trusted-approval/MCP create path.

**Boundary:** PR #26 adds journal persistence and a decision planner only. No filesystem cleanup, restart-time mutation, approval replay, MCP create tool, or Windows journal ACL setup is included. Unknown/moved stage files and conflicting observations require manual review. No power-loss durability guarantee is claimed.


### PR #28 — Verify approved content during READY-state recovery

- [x] Extend recovery file observations with SHA-256 and byte length read from the same held file HANDLE.
- [x] Require READY target reconciliation to match the approved digest and size before marking publication.
- [x] Require READY stage cleanup decisions to match the approved digest and size before requesting exact-handle cleanup.
- [x] Reject incomplete or malformed content observations and add regression tests for same-identity content changes.
- [ ] Implement the Windows recovery executor; it must obtain observations through held parent/file HANDLEs and perform no path-based deletion.
- [ ] Add process-termination injection tests and review Windows state-directory ACLs before connecting recovery to live create operations.

**Boundary:** This checkpoint hardens the pure classifier only. It does not open Windows files, delete stages, change journal state, consume approvals, or register an MCP create tool.


### PR #29 — Windows handle-relative recovery file primitive

- [x] Open existing stage/target leaves relative to a held parent HANDLE with FILE_OPEN and FILE_OPEN_REPARSE_POINT.
- [x] Treat only STATUS_OBJECT_NAME_NOT_FOUND as confirmed absence; other open failures remain incomplete observations.
- [x] Restrict sharing to read-only while the recovery HANDLE is held; request DELETE access only for stage cleanup.
- [x] Read bounded content and compute SHA-256 from the same HANDLE, with before/after identity, size, and link-count checks.
- [x] Permit deletion only through the exact stage HANDLE after checking its identity and single-link topology.
- [x] Add Windows integration tests for hashing, exact cleanup, missing names, read-only targets, hard links, and textual parent-path substitution.
- [ ] Add the orchestrating Windows recovery executor and integrate it with the journal/classifier.
- [ ] Add process-kill tests and randomized hard-link race stress; Windows state-directory ACL provisioning remains required before production use.

**Boundary:** This PR adds a native file HANDLE primitive only. It does not run recovery automatically, mutate journal state, consume approval, or register an MCP tool. Exact cleanup still requires the future executor to verify stage absence and target identity after closing the HANDLE.

### PR #31 — Explicit Windows create recovery executor

- [x] Add no-follow, handle-relative stage and target observations against held parent HANDLEs.
- [x] Treat only authoritative NTSTATUS name/path-not-found responses as confirmed absence; all other lookup failures require manual review.
- [x] Compare the complete parent directory identity chain with the journal.
- [x] Verify READY stage and target content SHA-256/byte count from the same HANDLE and deny new write/delete opens during hashing.
- [x] Delete an eligible stage only after re-opening it with DELETE access and rechecking exact file ID, type, delete-pending state, link count, and approved content for READY.
- [x] Recheck the target while the stage DELETE HANDLE is held; never delete if the target identifies the same file.
- [x] After deletion, verify the stage name is absent and recheck target identity/absence before recording ABORTED.
- [x] Add Windows CI tests for exact cleanup, unrelated-target preservation, stage-name substitution, READY target reconciliation, content mismatch, parent substitution, access denial, injected cleanup failure, hard-link alias, and PUBLISHED user edits.
- [x] Document the explicit, caller-invoked recovery executor in English and Persian.
- [ ] Add native process-termination injection around every transition and validate journal directory ACLs on Windows before connecting to production create flow.
- [ ] Integrate journal writes with create-only staging only after ACL and crash-injection gates.
- [ ] Integrate trusted approval and CommitValidationService before registering a create-only MCP tool.

**Boundary:** The executor is not called automatically at server startup, is not an MCP tool, and is not connected to the create adapter or approval service. It never replays a write or rename. It deletes only the exact stage file HANDLE whose identity and, for READY transactions, content match the journal. Ambiguous states are quarantined for manual review. Replace, move, delete, command execution and remote transport remain disabled.

### PR #32 — Windows create recovery process-interruption tests

- [x] Add a subprocess worker that exits abruptly at explicit journal/filesystem boundaries.
- [x] Cover PREPARING before stage creation and PREPARING after stage creation but before identity binding; both require manual review and never guess an unknown identity.
- [x] Cover STAGED and READY crashes; cleanup is limited to the exact stage HANDLE and verified content where required.
- [x] Cover a crash after no-replace publication but before PUBLISHED journal commit; reconcile by exact target identity and content without replaying the write/rename.
- [x] Cover a crash after PUBLISHED; preserve the target, including legitimate later edits.
- [x] Cover a crash after exact stage deletion but before ABORTED commit; require manual review rather than inferring success from stage-name absence.
- [x] Document the tested crash windows in English and Persian.
- [ ] Add randomized/concurrent hard-link race stress and validate Windows state-directory ACL provisioning before live create-flow integration.

**Boundary:** These are Windows CI subprocess tests only. They do not simulate power loss, kernel failure, controller-cache loss, or every NTFS crash-consistency case. Recovery remains explicit-call only and is not an MCP tool; the journal-aware create adapter invokes it on failures, but the application service and trusted approval flow are not connected yet.

### PR #33 — Protected Windows private state directory

- [x] Resolve the current-user SID from the process token using Win32 APIs.
- [x] Create `%LOCALAPPDATA%\\DevBridgeMCP` relative to a held parent directory HANDLE with an explicit security descriptor.
- [x] Apply a protected DACL with exactly current-user and LocalSystem full-control ACEs, inherited by child files/directories.
- [x] Open and retain the state-directory HANDLE without delete sharing; verify owner, DACL protection, ACE count, SIDs, masks, and inheritance flags from the HANDLE.
- [x] Reject existing directories with unexpected/inherited ACLs; do not silently repair them.
- [x] Verify the SQLite database file through the held directory HANDLE, reject reparse points, and check inherited ACLs.
- [x] Add `CreateTransactionJournal.from_private_state_directory` and retain the directory guard for the journal lifetime.
- [x] Add Windows-only tests for exact DACL provisioning, broad existing ACL rejection, directory rename denial, safe child names, and journal guard lifetime.
- [ ] Connect the guarded journal factory to the actual create service only after process-interruption and security review; no MCP mutation tool is registered.

**Boundary:** The private-state helper is isolated and Windows-only. It does not enable creation or start recovery automatically. It assumes the caller keeps the returned journal/guard alive while SQLite uses the database. Same-user malicious code, administrators, kernel components, filesystem filters, and offline disk access are outside this protection boundary.

### PR #34 — Journal-aware Windows create-only adapter

- [x] Persist PREPARING before exclusive stage creation (the transaction is created by the caller).
- [x] Compare the held parent HANDLE identity chain with the journalled preview identity chain.
- [x] Create the random stage exclusively relative to the held parent HANDLE.
- [x] Bind the exact stage file ID in STAGED before writing approved content.
- [x] Flush and read back the exact bytes through the same HANDLE; persist READY only when digest and size match.
- [x] Publish with handle-relative no-replace rename; verify the target name resolves to the same file ID; persist PUBLISHED.
- [x] On failure, close the stage HANDLE before invoking the explicit recovery executor.
- [x] Reconcile publication that completed before a failed PUBLISHED journal commit without replaying writes or rename.
- [x] Keep unknown PREPARING stage identities and parent-chain mismatches in RECOVERY_REQUIRED for manual review.
- [ ] Add an application service that consumes trusted approval, revalidates policy/resource fingerprints, creates the journal record, and calls this adapter.
- [ ] Register MCP create tools only after the application service and opt-in workspace grants are reviewed.

**Boundary:** The adapter is internal and Windows-only. It is not called by the MCP server. It requires a server-created journal record and a previously consumed trusted approval; the adapter itself does not request or consume approval. Replace, move, delete, command execution, and remote transport remain disabled.

### PR #35 — Approved create application service

- [x] Require the exact server-owned local RequestContext and an explicit FILE_CREATE workspace grant before preparing a create preview.
- [x] Generate the create preview server-side; refuse an existing target and enforce strict UTF-8/NUL/8 KiB limits.
- [x] Request approval only through ApprovalService and the trusted local UI.
- [x] Store approved PreparedFileOperation objects in a bounded (128-entry) in-memory map bound to request ID, client, session, workspace, and expiry.
- [x] Expose only the approval request ID and display summary; never accept mutable prepared arguments at commit time.
- [x] Consume the exact approval only after CommitValidationService rechecks identity, policy, policy version, and current resource fingerprint.
- [x] Persist PREPARING with the exact parent identity chain and approved content digest/size, then invoke the journal-aware adapter.
- [x] Verify final PUBLISHED journal state, file identity, digest, and size before reporting success.
- [x] Add tests for approval success/replay, rejection, default read-only policy, resource changes, foreign process context, and service shutdown.
- [x] Add a guarded ApprovalStore factory for approvals.sqlite3 under the protected Windows state directory.
- [x] Wire the application service into a managed server runtime with independent guarded approval/journal databases and orderly shutdown.
- [x] Add explicit per-workspace FILE_CREATE opt-in configuration; defaults remain directory.list + file.read.
- [x] Register narrow MCP prepare/commit tools only when an enabled workspace explicitly opts in; commit accepts request_id only.

**Boundary:** The application service remains internal and is not registered with MCP. The server's default read-only policy remains unchanged. The trusted approval UI is the only approval path; no model-controlled approval decision is accepted. Replace, move, delete, command execution, and remote transport remain disabled.


### PR #36 — Managed server runtime and opt-in Windows create tools

- [x] Extend WorkspaceSetting with a strict operations allow-list; default is directory.list + file.read.
- [x] Reject unsupported file.replace, file.move, and file.delete configuration values.
- [x] Build WorkspacePolicy from per-workspace grants and preserve default-deny behavior.
- [x] Fail server startup on non-Windows platforms if any enabled workspace requests file.create.
- [x] Create separate private-state HANDLE guards for create.sqlite3 and approvals.sqlite3.
- [x] Instantiate CreateApplicationService only when file.create is explicitly enabled.
- [x] Register prepare_create_file and commit_create_file only for opted-in configurations; commit accepts only request_id.
- [x] Add ServerRuntime context management and close services/guards after STDIO server shutdown.
- [x] Move pywin32 to a Windows-only runtime dependency for the trusted approval IPC/UI.
- [x] Add tests for default read-only tools, config validation, non-Windows fail-closed behavior, and Windows runtime/tool registration.

**Boundary:** This enables new-file creation only, and only for explicitly opted-in workspaces on Windows local STDIO. Each operation still requires trusted local UI approval and one-time commit revalidation. Existing targets are never replaced. Replace, move, delete, command execution, multi-client identity, and remote transport remain disabled.
