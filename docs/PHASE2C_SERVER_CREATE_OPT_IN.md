# Opt-in Windows create tools in the MCP server

## Default behavior

Every workspace defaults to exactly these operations:

`directory.list`, `file.read`

The server registers only the existing read/list tools. No create tool is present
unless a workspace explicitly opts in. The server rejects unsupported operation
names such as file.replace, file.move, and file.delete during configuration load.

## Explicit configuration

Example Windows TOML:

```toml
[workspaces.project]
root = "C:\\Users\\Developer\\Projects\\project"
enabled = true
operations = ["directory.list", "file.read", "file.create"]
```

The `operations` value must be a non-empty array without duplicates. The only
currently accepted values are directory.list, file.read, and file.create.
Omitting the value preserves the read-only default. A disabled workspace does
not receive grants even if file.create appears in its list.

## Runtime behavior

- file.create is supported only by the Windows local STDIO runtime. Startup
  fails closed on other platforms if any enabled workspace requests it.
- Windows startup opens two independent private-state directory HANDLE guards:
  one for create.sqlite3 and one for approvals.sqlite3.
- The approval UI is the only approval decision path. The model cannot approve
  its own request.
- prepare_create_file builds the exact preview and opens the trusted local
  approval UI. It returns a request ID and a display summary.
- commit_create_file accepts only that request ID. It accepts no path, content,
  or other mutable commit arguments.
- Commit revalidates identity, workspace grant, policy version, and resource
  fingerprint, then consumes the exact one-time approval.
- The create journal and held-HANDLE adapter publish without replacing an
  existing target. Failures are reconciled or quarantined for manual review.

## Managed lifecycle

Production entry point uses create_server_runtime() as a context manager. Its
close() method clears in-memory approved previews and closes the approval store
and journal guards after the MCP server stops. The compatibility create_server()
helper is read-only-only; create-enabled callers must use the managed runtime.

## Security boundary

This is still local STDIO only. The configuration opt-in enables only new-file
creation. Replace, move, delete, shell/process execution, Git command execution,
remote HTTP transport, and Cloudflare Tunnel remain disabled.
