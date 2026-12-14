# DevBridge MCP — Implementation Plan

## Strategy
Build and validate a secure local-only MVP before remote access. Each phase needs tests and documented limitations before the next phase begins. Do not build the remote gateway, approval UI, and multi-client management all at once.

## Phase 0 — Engineering foundation
- [x] Create Python package layout and pyproject configuration.
- [x] Pin dependencies and document supported versions.
- [x] Add validated configuration loading.
- [x] Add structured, redacted logging.
- [x] Add pytest and basic CI.
- [x] Define domain errors and operation result types.
- [x] Add a minimal MCP STDIO server with clean startup/shutdown.

Acceptance: reproducible installation; clean STDIO startup without protocol noise; safe configuration errors; tests run locally and in CI.

**Implementation note:** The branch includes the package, pinned runtime SDK, validated TOML settings, stderr logging with basic credential redaction, a minimal status tool, shared domain errors/result types, and CI. The first CI run exposed an invalid `log_level=None` passed to the SDK constructor; this was corrected. The latest push workflow for the current branch head completed successfully: 11 tests passed, including an actual MCP client subprocess smoke test over STDIO. The corresponding pull-request workflow is still completing its final steps.

## Phase 1 — Workspace registry and read-only tools
- [ ] Register and validate workspaces.
- [ ] Establish local client/session context.
- [ ] Implement secure path resolution in platform adapter.
- [ ] Add list-directory and read-text-file tools.
- [ ] Enforce file-size, traversal-depth, and output limits.
- [ ] Reject traversal, unsafe links, junctions, reparse points, and UNC paths by default.
- [ ] Audit access decisions.

Acceptance: reads restricted to registered workspaces; path escape tests pass; large files/directories bounded; no mutation tools yet.

## Phase 2 — Approval and safe file mutations
- [ ] Define pending/approved/rejected/expired/consumed states.
- [ ] Persist approval and audit state in SQLite.
- [ ] Bind approvals to client, session, workspace, exact arguments, and resource fingerprint.
- [ ] Add expiry and single-use atomic consumption.
- [ ] Implement a trusted local approval surface.
- [ ] Add create/edit/move operations with preview/diff.
- [ ] Add delete with explicit target and impact confirmation.
- [ ] Revalidate permissions, path, and resource state immediately before execution.
- [ ] Fail closed after crash/restart.

Acceptance: AI cannot approve its own request; replayed, expired, altered, or stale approvals are rejected; mutations require valid human approval; interrupted writes do not silently corrupt files.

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
| M1 | Secure workspace registration and read-only file access |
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
