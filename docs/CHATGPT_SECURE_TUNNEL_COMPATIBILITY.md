# ChatGPT and Secure MCP Tunnel compatibility

## Scope

This document records the integration boundary between DevBridge's generic authenticated
HTTP adapter and OpenAI's Secure MCP Tunnel. It does not enable a tunnel, public listener,
or ChatGPT connection.

## Two distinct authentication models

### Generic MCP clients

The current Phase 5 adapter uses operator-provisioned DevBridge bearer credentials and
a server-issued `X-DevBridge-Session` on every MCP HTTP request. It is intended for MCP
hosts that can perform the `POST /session` exchange and preserve both headers across
requests. This is not OAuth and must not be advertised as OAuth.

### ChatGPT custom MCP connections

ChatGPT's authenticated MCP integration expects an OAuth 2.1 authorization flow that
conforms to the MCP authorization specification. ChatGPT does not present arbitrary
operator API keys or machine-to-machine client-credentials grants as a substitute for
user OAuth. DevBridge must not label its current static bearer credential as an OAuth
access token or fabricate issuer/discovery metadata.

OpenAI Secure MCP Tunnel can carry a private/local MCP server to supported OpenAI
products without opening an inbound port. The tunnel client runs inside the machine or
network boundary and forwards MCP traffic to the configured local endpoint. It does
not itself convert a static DevBridge bearer credential into user OAuth.

## Possible integration profiles

1. **Per-user OAuth profile (preferred for multi-user ChatGPT use):**
   - Implement a real OAuth 2.1 authorization server or integrate an established identity
     provider.
   - Publish correct protected-resource and authorization-server metadata.
   - Validate access tokens on every MCP request and map the authenticated subject to
     a DevBridge client and workspace policy.
   - Keep DevBridge session/approval identity bound to that subject.
   - Test discovery, authorization, callback, token refresh/revocation, and tool-level
     authorization through the actual ChatGPT connection path.

2. **Single-operator tunnel profile (restricted, optional):**
   - Secure MCP Tunnel's tunnel-client can inject configured extra HTTP headers toward
     the configured MCP origin.
   - A static backend credential may therefore be held by the local tunnel-client and
     sent only on the local tunnel-client-to-DevBridge hop.
   - This profile represents one pre-authorized local operator, not separate ChatGPT
     end users. It must not expose multi-client grants, cross-user data, or mutation
     capabilities behind one shared credential.
   - Keep the credential in a protected local secret file/environment mechanism; never
     put it in repository files, command history, screenshots, or chat.
   - Confirm the exact header injection behavior and connector configuration using the
     pinned tunnel-client release before implementation.

## Data-flow and trust boundaries

Secure MCP Tunnel avoids public inbound exposure, but it is not an end-to-end local
transport. MCP requests, arguments, and responses pass through OpenAI's hosted tunnel
service and the tunnel-client control connection. Only the final hop from the local
tunnel-client to the configured DevBridge listener remains local.

OAuth discovery can traverse the tunnel, but the authorization server is not
automatically tunneled. A browser-facing authorization server and required endpoints
must be reachable by the actors performing the OAuth flow.

## Decisions for the current PR

- Keep the generic HTTP adapter separate from STDIO.
- Keep the current loopback-only listener and read-only tool surface.
- Do not claim ChatGPT compatibility for the custom bearer/session-header flow.
- Do not enable Cloudflare Tunnel, Secure MCP Tunnel, or a public listener in this PR.
- Treat ChatGPT per-user OAuth and the restricted single-operator tunnel profile as
  separate future integration choices.
- Do not merge until the current PR's CI and code review are complete; do not infer
  merge authorization from a request to continue implementation.

## References

- OpenAI authentication guidance: https://developers.openai.com/plugins/build/auth
- OpenAI Secure MCP Tunnel: https://developers.openai.com/api/docs/guides/secure-mcp-tunnels
- OpenAI MCP servers guide: https://developers.openai.com/api/docs/guides/tools-connectors-mcp
- tunnel-client architecture: https://github.com/openai/tunnel-client/blob/master/docs/architecture.md
