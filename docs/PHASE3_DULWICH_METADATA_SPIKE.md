# Dulwich Read-only Metadata Spike

## Status

Prototype only. This module is not composed into the MCP server, and no Git tool is registered.

## Implemented in the spike

- Uses pinned Dulwich 1.2.21 as a development dependency.
- Opens only the exact Workspace root; does not call `Repo.discover()`.
- Reads HEAD, local `refs/heads/*`, and a bounded commit walk.
- Does not invoke Git, a shell, or a subprocess.
- Does not call Dulwich porcelain commands.
- Rejects a `.git` file, a reparse-point Workspace root or `.git` directory, `.git/commondir`, `.git/objects/info/alternates`, `.git/info/grafts`, and `.git/shallow`.
- Closes the Dulwich repository object after inspection.
- Adds tests for no-config-loading, no-mutation, branch/history output, unsupported metadata pointers, and invalid limits.

## Explicit limitations

This spike is not a production filesystem security boundary. It does not yet prove that every nested directory/file under `.git` is free of symlinks or reparse points, does not provide handle-relative access to all Git object files, and does not implement status or diff. A private `Repo` subclass supplies an empty `ConfigDict` and overrides the config stack, so the metadata path does not load local/global config. The test that patches `ConfigFile.from_path` is a regression guard for this path; it is not proof that every Dulwich code path is safe.

The development dependency must not be moved into runtime dependencies until the repository-containment review is complete.

## Next validation gates

1. Verify Dulwich's exact file access behavior on Windows and Linux.
2. Test nested reparse-point/symlink substitution under `.git/objects` and `.git/refs`.
3. Verify that malformed pack/index/ref data fails closed and cannot cause writes.
4. Confirm that no global/system/local config include, gitattributes filter, hook, pager, credential helper, or external process is loaded or executed.
5. Only then design staged/unstaged status and bounded diffs.
6. Do not register MCP tools until all gates pass.
