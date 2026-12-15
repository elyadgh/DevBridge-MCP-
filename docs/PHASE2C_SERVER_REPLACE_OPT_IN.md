# Opt-in Windows Replace and Recovery MCP Tools

## Status

The server exposes replacement and recovery tools only when an enabled workspace explicitly grants both `file.replace` and `file.recover`. The two operations must be enabled together. The runtime rejects unpaired grants, and both are Windows-only.

Example:

```toml
[workspaces.project]
root = "C:/Development/project"
enabled = true
operations = ["directory.list", "file.read", "file.replace", "file.recover"]
```

## Tools

- `prepare_replace_file(workspace, path, content)`: builds a bounded UTF-8 diff preview, captures the original target HANDLE identity and parent HANDLE identity chain, and requests approval in the trusted local Windows UI.
- `commit_replace_file(request_id)`: accepts only the approved request ID. The server revalidates the exact preview/fingerprint, consumes the one-time approval, creates the replacement journal record, and invokes the Windows journalled adapter.
- `list_replace_recovery_candidates(workspace)`: lists unfinished transactions only in the requested authorized workspace.
- `prepare_file_recovery(transaction_id)`: the server observes the journal and filesystem through held HANDLEs, derives one recovery action, and requests a separate `file.recover` approval.
- `commit_file_recovery(request_id)`: executes only the one action bound to that approved request. The caller cannot supply a path or choose an action.

## Runtime lifecycle

The server opens the replace journal and shared approval store inside the Windows private state directory. The replacement application service and recovery application service are closed before their backing stores/journals. Closing the runtime invalidates any approved-but-uncommitted in-memory request.

No recovery action runs automatically at startup. A restarted server exposes unfinished transactions through `list_replace_recovery_candidates`; a human-approved recovery step is required for each state transition.

## Safety properties

- Read-only remains the default.
- Replace and recovery grants are paired and workspace-scoped.
- Replacement is full-file UTF-8 text replacement, not a patch API.
- New content is limited to 8 KiB; original target is limited to 1 MiB; the complete diff preview must fit the trusted UI limit.
- The original backup is retained after successful replacement.
- Backup-then-publish is not atomic: the target name is absent between two handle-relative no-replace renames.
- Every recovery step requires a separate approval. No multi-step automatic rollback is performed.
- Ambiguous file identity, content, or namespace states require manual review.
- Move, delete, shell/process execution, remote transport, and automatic startup recovery remain unavailable.

## Manual validation still required

CI covers the Windows runner and Ubuntu portable suite. Before treating this as ready for sensitive work, manually validate the approval UI and filesystem behavior on the actual supported Windows desktop and local NTFS volume. CI is not a substitute for that validation.
