# DevBridge MCP — Alpha Release Checklist

## Release identity

- Target version: `0.1.0a1` (PEP 440 pre-release).
- Channel: GitHub pre-release / experimental developer preview.
- Platform focus: Windows 10/11, Python 3.12.
- Non-goal: production deployment or public/remote exposure.

## Included scope

- MCP STDIO server with named workspace registration, default-deny access, directory listing, and bounded UTF-8 text reads.
- Windows-only, opt-in file creation through trusted local approval.
- Windows-only, opt-in file replacement and explicit recovery through separate approvals. This is backup-then-publish, not atomic.
- Windows-only, opt-in configured process execution through trusted local approval. Child processes are not sandboxed to the workspace.
- Separate authenticated Streamable HTTP preview on `127.0.0.1:8765`, with client credentials/sessions and read-only tools only.

## Explicit exclusions

- No Git MCP tools; the Windows/NTFS snapshot prototype has not passed manual validation.
- No Cloudflare Tunnel, public listener, reverse proxy, or remote deployment.
- No production Linux support.
- No named MCP host is certified.
- No unrestricted shell, delete/move/rename, automatic backup cleanup, or automatic recovery.
- No claim of production-grade security or power-loss durability.

## Mandatory pre-release checks

- [ ] Build the wheel and source distribution from a clean Python 3.12 environment.
- [ ] Install the built artifact into a fresh environment and run the documented read-only STDIO quick start.
- [ ] Confirm the package version is exactly `0.1.0a1` before tagging.
- [ ] Run the full CI workflow on Windows and Ubuntu for the exact release commit; both jobs must succeed.
- [ ] Check that English and Persian READMEs, `docs/SECURITY.md`, `docs/IMPLEMENTATION_PLAN.md`, and `docs/IMPLEMENTATION_STATUS.fa.md` agree.
- [ ] Verify no secrets, local configuration, credentials, or generated state are committed.
- [ ] Review the final diff and dependency pins.
- [ ] Publish a GitHub pre-release with the known limitations and no-production-use warning.

## Manual validation status

The following are not established by ordinary CI and must not be described as manually verified unless a real Windows desktop/NTFS test is completed:

- Trusted approval UI behavior for the complete create/replace/recovery workflows.
- Replace/recovery behavior on a disposable local NTFS workspace, including an interrupted transaction.
- Process execution through the real approval UI.
- Installer/first-run behavior on a clean Windows 10/11 machine.
- Compatibility with any specific MCP host or Inspector workflow.

If these manual checks cannot be completed before the first Alpha, publish only as an explicitly experimental developer preview and keep risky operations opt-in. Do not recommend enabling replace/recovery or process execution on valuable workspaces.

## Exit checkpoint

After the Alpha pre-release is published:

1. Record the release tag, commit SHA, CI run, and release URL.
2. Update both implementation-status documents.
3. Stop DevBridge feature work and retain the Beta backlog.
4. Resume only when manual Windows/NTFS validation and the deferred security/packaging work can be performed.
