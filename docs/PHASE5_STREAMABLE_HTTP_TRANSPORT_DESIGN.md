# Phase 5 — Authenticated Streamable HTTP transport design

## Status

Design only. This document does not enable an HTTP listener, authenticated route, or remote access. The current production entry point remains MCP STDIO.

The project pins **mcp==2.3.0**. Implementation must be checked against that exact installed version. The SDK exposes a Streamable HTTP ASGI application through **MCPServer.streamable_http_app()**; the hosting ASGI application must own its session-manager lifespan. References: [SDK v2.3.0 release notes](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) and [ASGI hosting documentation](https://py.sdk.modelcontextprotocol.io/run/asgi/).

## Goals

- Add an optional authenticated Streamable HTTP transport without changing or weakening STDIO.
- Reuse existing application services, workspace policy, approval flow, registry, and commit leases.
- Authenticate every HTTP request with an operator-issued DevBridge bearer credential.
- Bind every request to a server-owned ClientSessionProvider context.
- Bind the listener to loopback only in this phase.
- Fail closed on missing, malformed, expired, revoked, disabled, cross-client, or mismatched credentials/sessions.
- Keep Cloudflare Tunnel and public exposure out of this phase.

## Explicit non-goals

- No public listener, router port forwarding, or Cloudflare Tunnel.
- No OAuth authorization server or browser login in the first transport slice. Existing credentials are operator-provisioned bearer credentials, not OAuth access tokens; do not describe them as OAuth-compliant.
- No identity, workspace, operation, approval, or session values accepted from MCP tool arguments, JSON-RPC bodies, query parameters, or untrusted proxy headers.
- No MCP tools for client provisioning, credential rotation, grant administration, or revocation.
- Cloudflare Access is not a substitute for DevBridge authentication.
- No unrestricted shell or new mutation operation.

## Transport and application architecture

Keep two separately composed entry points:

1. **STDIO runtime:** preserve LocalIdentityProvider, configured local workspace grants, tool behavior, and lifecycle. Do not route STDIO requests through the remote-client registry.
2. **Authenticated HTTP runtime:** construct a separate authenticated identity/session provider, registry-backed dynamic workspace-grant policy, and request-context resolver. Reuse domain/application services and their explicit RequestContext parameters.

The HTTP runtime must not reuse the local STDIO principal or its static grants. Each tool handler obtains context from a server-owned request-context accessor established by the authenticated transport boundary. Context must be reset in a finally block and must not leak across concurrent ASGI tasks.

### HTTP endpoints

Use a parent ASGI application that owns both the MCP ASGI sub-application and DevBridge session endpoints.

| Endpoint | Method | Purpose | Authentication |
|---|---|---|---|
| /session | POST | Create a DevBridge server-owned session | Bearer credential |
| /session | DELETE | Close the caller's DevBridge session and invalidate its approvals | Bearer + session header |
| /mcp | POST/GET/DELETE | MCP Streamable HTTP transport | Bearer + session header |

The session-creation response contains only the opaque DevBridge session ID and uses Cache-Control: no-store. It must never return credential material or internal registry details.

### Separate DevBridge session header

Use a dedicated **X-DevBridge-Session** header for the application identity session. Do not assume MCP's **Mcp-Session-Id** is equivalent:

- SDK transport session identifiers belong to the MCP transport layer.
- The pinned SDK supports Streamable HTTP behavior across protocol generations; the newer stateless request path does not rely on the legacy MCP session header.
- Approval records and commit validation require one stable DevBridge session across separate prepare/commit calls.

The DevBridge session ID is only a lookup key, never proof of identity. Every /mcp request must present both:
- Authorization: Bearer <operator-issued-credential>
- X-DevBridge-Session: <server-issued-session-id>

Before MCP dispatch, the transport boundary calls ClientSessionProvider.authenticate_request(bearer_token, session_id) for every request. This method remains authoritative for matching the active session to the exact client and credential. Do not cache successful authentication across requests.

A client first calls POST /session with its bearer credential, retains the returned session ID, and sends both headers on every MCP request. A client that cannot perform this exchange or attach a custom per-request header is not supported by this first adapter. Never downgrade silently to bearer-only or anonymous access. Verify this behavior against each intended MCP host before documenting compatibility.

## Authentication and request context

- Parse exactly one Authorization header using the Bearer scheme. Reject duplicate, malformed, empty, oversized, or invalidly encoded values.
- Reject missing or malformed X-DevBridge-Session.
- Call the session provider before passing a request to the MCP ASGI app.
- Place the returned immutable RequestContext in a request-scoped context variable or equivalent server-owned request-state mechanism. Application services receive only that context; they never parse headers or bearer tokens.
- Reset request context in all success, error, and cancellation paths.
- Never log bearer values, session IDs, or raw authorization headers.
- Return generic authentication errors that do not reveal whether a client, credential, or session exists.
- Registry/storage errors are service-unavailable failures and must fail closed; never convert them into anonymous/local identity.
- Credential revocation, rotation, client disablement, session closure, and exact workspace-operation commit leases continue to use existing lifecycle and SQLite transaction mechanisms.

The SDK's optional TokenVerifier / AuthSettings integration is designed around OAuth resource-server metadata. Do not configure a fictitious issuer or misrepresent DevBridge's operator-issued credential scheme. A later OAuth-compatible flow may adopt the SDK's built-in bearer middleware after a real issuer and client acquisition flow are selected.

## ASGI composition and network boundary

- Build the Streamable HTTP app with the exact API available in pinned mcp==2.3.0; add a compatibility test that constructs and starts the app.
- The hosting ASGI lifespan must start and stop the MCP session manager and close all DevBridge resources in a deterministic order.
- Bind the HTTP server to 127.0.0.1 only. Reject configuration requesting 0.0.0.0, ::, or a non-loopback address in this phase.
- Keep the SDK's DNS-rebinding / Host / Origin protection enabled and configure only exact loopback host/origin forms needed by local clients.
- Do not enable browser CORS in the first slice. If later required, use an explicit origin allowlist and only the headers/methods required by Streamable HTTP and the DevBridge session header.
- Do not trust Forwarded, X-Forwarded-For, X-Forwarded-Host, Cloudflare identity headers, or arbitrary proxy metadata. Proxy support is a later phase with a defined trusted-proxy boundary.
- Keep MCP transport session limits separate from DevBridge client-session limits; both must be bounded.
- Set explicit request-body, header-size, in-flight request, and per-client concurrency limits. Choose and document numeric defaults before implementation; never use unlimited settings.
- Keep normal MCP streaming behavior unless a tested product requirement justifies JSON-only responses.

## Tool registration and service composition

Refactor tool registration so the same tool definitions can be composed with either the existing local STDIO context resolver or an authenticated HTTP request-context resolver.

Do not duplicate domain authorization inside the HTTP adapter. All tools continue to call shared application services and WorkspacePolicy. The HTTP policy uses RegistryWorkspaceGrantProvider and remains default-deny.

Before enabling any mutation over HTTP, prove that:
- prepare and commit use the same server-owned client/session context;
- approval is bound to client, session, workspace, operation, arguments, resource fingerprint, and policy version;
- commit obtains the exact workspace-operation lease;
- credential revocation or grant change cannot race past the commit lease;
- the trusted local approval UI remains the only approval authority.

The first vertical slice exposes only status, workspace listing, directory listing, and bounded text read. Mutation tools remain disabled on authenticated HTTP until separate end-to-end approval and commit tests pass on Windows.

## Required test gates

### Authentication and session tests

- Missing, malformed, duplicate, expired, revoked, and unknown bearer credentials are rejected.
- Missing, malformed, unknown, expired, and cross-client session IDs are rejected.
- A valid credential paired with another client's session is rejected.
- Credential rotation, revocation, and client disablement block the very next request.
- Session close invalidates its pending and approved requests.
- Idle and absolute timeout boundaries are enforced.
- Registry outage or corrupt registry state fails closed.
- Session creation and authentication are rate-limited and bounded.

### Transport tests

- The app constructs and runs with the pinned MCP SDK version.
- MCP initialize/discovery, list-tools, and tool-call paths work with supported protocol versions.
- Requests without valid DevBridge headers never reach tool dispatch.
- Request context cannot leak between concurrent clients or sequential requests handled by a reused worker.
- MCP transport session termination and DevBridge session termination have explicit, tested behavior.
- Host-header, Origin, DNS-rebinding, oversized-body, malformed-header, unsupported-method, and request-cancellation cases fail safely.
- The listener binds only to loopback; test the actual bound socket address.
- Existing STDIO tests remain unchanged and pass.

### Authorization and mutation tests

- Two clients with disjoint grants can access only their own workspaces.
- A client with no grants receives default-deny for every workspace operation.
- A read grant cannot authorize a mutation.
- Prepare/commit cannot cross client or session boundaries.
- Revocation and grant changes serialize with approved commits.
- No mutation tool is exposed until these gates and the trusted approval workflow are verified end to end.

## Rollout sequence

1. Add the transport design and pin-specific SDK compatibility tests.
2. Add request-context resolver abstractions without changing STDIO behavior.
3. Compose an authenticated HTTP runtime with no mutation tools.
4. Add the /session exchange and per-request bearer/session gate.
5. Add loopback-only Streamable HTTP and transport-level denial/concurrency tests.
6. Verify actual host compatibility for custom session headers.
7. Only after the read-only transport is stable, plan mutation-tool exposure as a separate security review.

## Acceptance criteria

- STDIO behavior and local identity remain unchanged.
- Every HTTP request is bound to a verified bearer credential and an active server-owned DevBridge session.
- Per-client workspace grants are enforced by the shared policy.
- No remote or public network interface is exposed.
- No request can reach MCP dispatch without passing the authentication/session boundary.
- No session or request identity can be supplied through MCP tool arguments.
- Windows and Ubuntu CI pass, while Windows desktop/NTFS-specific manual gates remain separately documented.
- Client compatibility is claimed only for hosts that have passed real session-exchange and custom-header tests.
