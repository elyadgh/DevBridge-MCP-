# DevBridge MCP — Project Context & Handoff

> **Purpose:** This is the single entry point for a future maintainer or AI assistant resuming DevBridge. Read this file first, then consult the linked source documents and inspect the code before making changes.
>
> **Last verified against repository:** `main` at `b8b6f17f04c2f9520eae3485b4c30d5b0bd6c675`.
> **Release:** `DevBridge-MCP-v0.1.0a1` (published GitHub pre-release; not a stable release).

## 1. Project in one paragraph

DevBridge MCP is a self-hosted Model Context Protocol server intended to let AI clients inspect and perform carefully controlled development work on a user's own computer. It combines workspace-scoped access, explicit human approval for sensitive operations, and multi-client identity/session isolation. The Alpha contains a local STDIO path and an authenticated, read-only Streamable HTTP preview. It is an experimental developer preview, not a production-ready remote coding agent or a security sandbox.

Repository: https://github.com/elyadgh/DevBridge-MCP-

## 2. Product decisions that must not be silently changed

These are user-approved architectural choices:

- **Access model:** hybrid.
- **Command execution:** approval required.
- **Clients:** multi-client.
- **Workspace boundary:** named, explicitly configured workspaces; authorization must be enforced at the service boundary and revalidated at commit time.
- **Sensitive actions:** default-deny / fail-closed; do not treat an AI request as user approval.
- **Language/docs:** maintain English and Persian user-facing documentation; root README offers language selection.
- **Graphify:** explicitly out of scope; do not introduce it into project work.
- **Cloudflare:** a possible future deployment layer only. Do not expose a public listener or configure a tunnel as part of the Alpha.

Any change to these decisions requires asking the project owner first.

## 3. Current release and verified state

- Package version: `0.1.0a1` (PEP 440 alpha).
- GitHub pre-release: https://github.com/elyadgh/DevBridge-MCP-/releases/tag/DevBridge-MCP-v0.1.0a1
- Release tag: `DevBridge-MCP-v0.1.0a1`.
- Release is published and marked **prerelease**; it is not a stable release.
- Last verified `main` commit at handoff: `b8b6f17f04c2f9520eae3485b4c30d5b0bd6c675` (PR #90).
- PRs #86–#90 completed the official MCP SDK client test, Inspector compatibility documentation, Alpha readiness docs, package version/build validation, and release-status refresh.
- Recorded CI evidence for the final status-refresh commit: workflow run `50350329969` succeeded; Alpha package validation run `50350330029` succeeded. Earlier package validation covered Windows and Ubuntu, wheel/sdist build, metadata validation, fresh-venv installation, and smoke checks.
- Do not assume the release has downloadable attached assets: the release API showed an empty assets list. Check the release page/API again if assets matter.

**Important:** CI success is not equivalent to manual validation on the owner's actual Windows workstation, certification with a particular MCP host, or production security approval.

## 4. Alpha scope

### Included / represented in the Alpha

- MCP over STDIO.
- Named, bounded workspaces and read-oriented operations such as workspace listing and bounded file/text reads.
- Windows approval-backed create workflow.
- Replace/recovery and process execution exist as opt-in, experimental capabilities with significant limitations; inspect current configuration and tool registration before enabling them.
- Authenticated Streamable HTTP preview, read-only, loopback-only at `127.0.0.1:8765`.
- Multi-client credentials, sessions, and workspace grants in the HTTP preview.
- Official MCP Python SDK client integration test.

### Explicitly not included / not claimed

- Git MCP tools exposed to clients.
- Cloudflare Tunnel, public listener, or remote access.
- Production Linux support.
- Certification for a named MCP host or MCP Inspector.
- Unrestricted shell access.
- A sandbox for arbitrary child processes.

Do not broaden Alpha scope without a new, explicit product decision.

## 5. Security model and caveats

The repository's security documentation describes layered controls, including:

- Authenticated/versioned approval decision frames and restrictive Windows named-pipe ACLs.
- Rejection of remote pipe clients and validation of the launched approval UI process identity.
- Explicit Approve/Reject behavior; closing the approval UI rejects.
- One-time atomic approval consumption, audit records, and commit-time revalidation.
- Workspace/client authorization checks and invalidation of sessions/approvals on credential revocation or session closure.
- Process-runner checks for tool identity, executable identity/hash, working-directory handle, bounded output/timeouts, cleanup, and restricted process setup.
- Create-only staging, verification, flush, and publication workflow.

These controls do **not** eliminate the following limitations:

1. **Replace is not atomic.** It uses backup-then-publish; there may be a short interval between renames when the destination name is absent.
2. **Process execution is not a sandbox.** A child process runs with the DevBridge account's privileges and may access resources outside the workspace or use the network. Approval does not make arbitrary commands safe.
3. **Windows-specific behavior needs real-machine validation.** Git snapshot prototype and native handle behavior have not been manually validated on the owner's Windows/NTFS workstation as part of the documented Alpha evidence.
4. **No production claim.** Do not use valuable data or expose the preview publicly. Treat all AI-provided content and workspace files as untrusted input, including possible prompt-injection content.

For any security-sensitive change, read `docs/SECURITY.md` and the relevant phase design before touching implementation.

## 6. Repository navigation

Start with these documents:

| File | Why to read it |
|---|---|
| `README.md` | English overview, installation/use entry point, language selector |
| `README.fa.md` | Persian overview and user instructions |
| `docs/PROJECT_SPEC.md` | Product requirements and approved high-level behavior |
| `docs/ARCHITECTURE.md` | System architecture and component boundaries |
| `docs/IMPLEMENTATION_PLAN.md` | Original phased plan and intended sequencing |
| `docs/IMPLEMENTATION_STATUS.fa.md` | Current Persian implementation and validation status |
| `docs/SECURITY.md` | Threat model, security boundaries, guarantees and non-guarantees |
| `docs/ALPHA_RELEASE_CHECKLIST.md` | Alpha release criteria and remaining manual checks |
| `docs/CHATGPT_SECURE_TUNNEL_COMPATIBILITY.md` | Future secure-tunnel compatibility considerations; not authorization to deploy publicly |

The `docs/` directory also contains detailed phase specifications, implementation notes, validation records, and Persian counterparts for selected documents. Use the directory listing and search by phase/topic rather than assuming this table is exhaustive.

Implementation lives under `src/`; automated tests live under `tests/`; CI workflows live under `.github/workflows/`; helper scripts live under `scripts/`. Inspect the current tree and source before relying on any remembered module or symbol names.

## 7. Development and verification workflow

Before changing code:

1. Fetch the latest `main`; do not rely on this handoff's commit if the repository has moved.
2. Read this file, the relevant architecture/security/phase document, and the affected implementation and tests.
3. Identify the smallest safe change and its threat-model implications.
4. Add or update tests, including adversarial/failure-path coverage where relevant.
5. Run the repository's documented test and lint/build commands; inspect `pyproject.toml` and CI workflows for the authoritative commands.
6. Report exactly what ran, on which platform, and what did not run. Never describe a test as passed unless its result was observed.
7. For GitHub changes, use a focused branch and PR. Review the diff, CI, and review comments.
8. **Never merge a PR without fresh state verification and explicit owner approval.** Immediately before merge, fetch the PR and verify it is open, not already merged, the head SHA is unchanged, and it is mergeable. Merge using that exact expected head SHA. Then verify the merged result and CI on the resulting commit.

The owner may be working without access to Windows. Do not claim a Windows manual test was performed unless it actually was.

## 8. Outstanding validation and Beta backlog

The following are known follow-up areas, not promises that they have been completed:

- Manual Windows 10/11 + NTFS validation on a real workstation.
- End-to-end human review of the approval UI and create/replace/recovery/process flows.
- Compatibility testing with intended MCP clients/hosts and MCP Inspector.
- Further security hardening and independent review of trust boundaries.
- Backup/restore and recovery testing under interruption and disk/error conditions.
- Dependency and packaging review.
- A deliberate Linux adapter/support decision and platform-specific validation.
- Installation, upgrade, rollback, and operational documentation.
- Revisit remote access only after a separate threat model, authentication/authorization review, and explicit owner approval. A tunnel alone is not a security design.

Do not continue adding features merely to make the roadmap look complete. First close validation gaps and establish clear Beta acceptance criteria.

## 9. Working agreement with the project owner

- Communicate in Persian unless the owner asks otherwise.
- Be precise about completed, tested, untested, and proposed work.
- Provide periodic concise progress reports during substantial tasks.
- Ask before merging each PR; approval to continue work is not approval to merge.
- Do not claim background work or actions that were not actually performed.
- Do not use Windows-only validation claims when Windows is unavailable.
- The owner wants to pause DevBridge after the Alpha handoff and move to another project; resume only when asked.

## 10. Resume checklist for a future assistant

When asked to continue DevBridge:

- [ ] Fetch latest `main`, latest release, open PRs, and recent CI.
- [ ] Compare the live repository against the release/commit recorded above.
- [ ] Read this handoff and the relevant linked documents.
- [ ] Inspect actual source and tests; do not infer implementation details from docs alone.
- [ ] Confirm the owner's current goal and whether the task is Alpha maintenance or Beta planning.
- [ ] State known limitations and the exact validation plan before risky changes.
- [ ] Use a branch and PR; request explicit approval before merging.

**Source of truth:** the current repository code, tests, Git history, CI results, and published release take precedence over this handoff whenever they disagree. Update this file when durable project decisions or release state change.
