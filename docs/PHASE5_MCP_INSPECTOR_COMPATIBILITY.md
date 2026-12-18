# MCP Inspector compatibility — Phase 5

## Status

**Documented procedure; not yet empirically certified.** The current DevBridge HTTP preview is loopback-only and read-only. This procedure describes how to test it with the MCP Inspector CLI. A successful run must be observed before claiming Inspector compatibility.

This is a two-step connection because DevBridge requires a server-owned session:
1. Send the operator-issued Bearer credential to `POST /session`.
2. Send both the Bearer credential and returned `X-DevBridge-Session` header on every MCP request to `/mcp`.

The Inspector supports repeatable custom HTTP headers for Streamable HTTP. Its static-header feature does **not** perform DevBridge's `POST /session` exchange or dynamically capture the returned session ID. The session must be provisioned separately. References: [Inspector server configuration](https://github.com/modelcontextprotocol/inspector/blob/main/docs/mcp-server-configuration.md) and [Inspector CLI documentation](https://github.com/modelcontextprotocol/inspector/blob/main/clients/cli/README.md).

## Preconditions

- Run DevBridge locally using its documented authenticated HTTP entry point.
- Confirm the listener is bound to `127.0.0.1:8765`; do not expose it on a LAN or public interface.
- Provision a dedicated, short-lived test client with read-only grants to a disposable workspace.
- Use a disposable credential for manual testing. Do not paste production credentials into terminals, chat, screenshots, or repository files.
- Install a supported Node.js release (`^22.23.4`, `^24.22.1`, or `>=26.12.1`). This procedure pins Inspector **2.19.0** for reproducibility; review and update the pin deliberately when adopting a newer release. See the [Inspector 2.19.0 release](https://github.com/modelcontextprotocol/inspector/releases/tag/2.19.0) and [package requirements](https://www.npmjs.com/package/@modelcontextprotocol/inspector).

## Step 1 — Create a DevBridge session

PowerShell example:

```powershell
$secure = Read-Host "DevBridge test bearer credential" -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
  $env:DEVBRIDGE_BEARER = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
} finally {
  [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
  $secure.Dispose()
}
$session = Invoke-RestMethod `
  -Method Post `
  -Uri "http://127.0.0.1:8765/session" `
  -Headers @{ Authorization = "Bearer $env:DEVBRIDGE_BEARER" }

$env:DEVBRIDGE_SESSION = $session.session_id
if (-not $env:DEVBRIDGE_SESSION) { throw "DevBridge did not return session_id" }
```

The response must contain a non-empty `session_id`. Treat it as sensitive session metadata: do not log or share it. It is not a credential and must never be accepted without the matching Bearer credential.

If the request fails, stop. Do not try bearer-only access, remove the session requirement, or disable Host/Origin validation to make the client connect.

## Step 2 — Ask Inspector CLI to list tools

```powershell
npx --yes @modelcontextprotocol/inspector@2.19.0 --cli `
  "http://127.0.0.1:8765/mcp" `
  --transport http `
  --method tools/list `
  --header "Authorization: Bearer $env:DEVBRIDGE_BEARER" `
  --header "X-DevBridge-Session: $env:DEVBRIDGE_SESSION"
```

Inspector v2 documents `--header "Name: Value"` as repeatable for HTTP/SSE clients. The two headers above are both mandatory for DevBridge. **Command-line arguments may be visible to other local processes and may be retained in shell/process diagnostics.** Use only a disposable local test credential, on a trusted machine, and revoke it immediately after testing. This is a compatibility smoke-test procedure, not a recommended production secret-delivery mechanism.

Expected tool names on the current HTTP preview:

- `get_server_status`
- `list_workspaces`
- `list_directory`
- `read_text_file`

The HTTP preview must not expose mutation or process-execution tools. If Inspector shows additional tools, stop and investigate rather than continuing.

## Step 3 — Validate one read-only call

After `tools/list` succeeds, use the Inspector CLI against a disposable test workspace to call `get_server_status` or `list_workspaces`. A successful `tools/list` alone does not prove tool-call authorization, workspace isolation, or revocation behavior.

For a full compatibility record, capture:
- exact Inspector package version and Node.js version;
- OS and DevBridge commit SHA;
- successful session creation (record status only; never record the token/session ID);
- successful `tools/list` and one read-only `tools/call`;
- confirmation that no mutation/process tools are present;
- result of a negative test with a missing or mismatched session header;
- confirmation that the test credential was revoked afterward.

Do not record secrets in CI logs or upload terminal transcripts containing headers.

## Step 4 — Close the DevBridge session and revoke the test credential

PowerShell:

```powershell
Invoke-RestMethod `
  -Method Delete `
  -Uri "http://127.0.0.1:8765/session" `
  -Headers @{
    Authorization = "Bearer $env:DEVBRIDGE_BEARER"
    "X-DevBridge-Session" = $env:DEVBRIDGE_SESSION
  }

Remove-Item Env:DEVBRIDGE_SESSION
Remove-Item Env:DEVBRIDGE_BEARER
```

Then revoke the test credential using the local `devbridge-admin` command. Session closure and credential revocation are separate cleanup actions; perform both.

## Limitations and certification boundary

- This procedure targets **Inspector CLI**, not the Inspector browser UI.
- Inspector's custom-header support solves header injection only. It does not implement the DevBridge session bootstrap.
- The procedure has not yet been run against the project gateway. Do not mark Inspector compatibility as verified until the exact steps pass against a running build.
- This does not certify Claude Desktop, Cursor, VS Code, ChatGPT, or any other MCP host.
- It does not authorize public binding, reverse-proxy trust, Cloudflare Tunnel, Secure MCP Tunnel, or mutation tools.
- Do not weaken the DevBridge authentication/session checks to accommodate a client. A host that cannot perform the bootstrap and send both headers is unsupported by this adapter.
