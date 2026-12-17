# Phase 3 — Read-only Git Inspection Design

## Status

Design checkpoint only. No Git MCP tools are implemented by this document. The current repository still has no Git inspection surface.

## Goal

Provide bounded, read-only repository context to coding clients without exposing a shell, invoking Git hooks, running external diff/filter programs, or changing repository state.

Initial MCP tools proposed:

- `git_status(workspace)`: current branch/HEAD and bounded staged, unstaged, and untracked path summaries.
- `git_diff(workspace, area)`: bounded staged or unstaged text diff; no arbitrary pathspec in the first version.
- `git_branches(workspace)`: local branch names and current branch only.
- `git_log(workspace, limit)`: bounded recent commit metadata.

All outputs are untrusted repository content. They may contain prompt injection and must never change DevBridge policy.

## Non-goals

- No Git CLI, shell, PowerShell, CMD, or subprocess invocation.
- No stage/add, commit, checkout/switch, branch creation/deletion, reset, restore, stash, fetch, pull, push, merge, rebase, or remote access.
- No submodule initialization, linked worktree discovery, bare-repository support, or repository discovery above the selected Workspace.
- No execution of hooks, external diff drivers, clean/smudge filters, credential helpers, or pager programs.
- No promise that Git metadata or repository files are trustworthy.

## Candidate implementation

Evaluate Dulwich as a pure-Python Git object/index reader. It supports Python on Windows and Linux and does not require a Git executable. The project is MIT-licensed; Dulwich is dual-licensed Apache-2.0 or GPL-2.0-or-later, so the Apache-2.0 option must be recorded in dependency review.

References:
- https://www.dulwich.io/
- https://www.dulwich.io/getting-started/
- https://www.dulwich.io/api/dulwich.repo.Repo.html
- https://www.dulwich.io/api/dulwich.porcelain.html
- https://www.dulwich.io/api/dulwich.diff.html

Use a pinned, reviewed Dulwich release. Prefer low-level `Repo`, refs, object-store, index, and commit-walker APIs. Do not expose or dynamically dispatch the broad `dulwich.porcelain` command surface: that module also contains mutating operations. Do not call network-capable APIs.

### Important library security gate

Dulwich has configuration, gitattributes, and filter abstractions, including process-filter support. Before using any working-tree status/diff helper, verify whether it can read external config includes or invoke a filter driver. The implementation must not use default global/system config stacks, external filter registries, or a blob normalizer that can launch processes. If this cannot be guaranteed, implement the relevant read-only comparison directly over the index, object store, and safe Workspace file reads instead of using the porcelain helper.

Do not use `Repo.discover()`: it searches parent directories and can cross the selected Workspace boundary. Open only the exact Workspace root after validating its repository metadata.

## Repository boundary

First version accepts only a normal, non-bare repository whose root is exactly the configured Workspace root and whose `.git` entry is a real directory.

Fail closed on:
- `.git` as a file (linked worktree or submodule pointer).
- Bare repositories, nested repositories, linked worktrees, and submodules.
- `.git` directory or metadata files that are symlinks, junctions, or Windows reparse points.
- `.git/commondir` and `.git/objects/info/alternates` (metadata/object references outside the Workspace).
- External object stores, unsupported object formats/extensions, malformed refs/indexes, and paths escaping the Workspace.

Use the existing Workspace authorization and Windows handle-relative resolver to validate the root and metadata paths. Do not rely on string prefix checks as a filesystem security boundary. The first implementation may reject repositories whose metadata layout cannot be proven to remain within the Workspace.

## Read-only data model

- HEAD: resolve the symbolic or detached HEAD without invoking Git.
- Branches: enumerate only local `refs/heads/*`; no remote refs in the first version.
- Commit log: traverse parent commits with a hard maximum (proposed default 20, hard maximum 50); expose abbreviated/full SHA, timestamp, author, and a single-line subject.
- Index/status: compare HEAD tree to index for staged changes. Compare tracked index entries to safe file reads for unstaged changes. Report untracked paths as bounded candidates; ignore rules are deferred unless they can be parsed without external configuration or code execution.
- Diff: produce a bounded unified text diff from raw blob/worktree bytes. Do not apply clean/smudge filters or textconv. Mark binary, unreadable, oversized, or truncated files explicitly rather than guessing.

## Resource limits

Initial proposal, subject to tests:

| Resource | Limit |
|---|---:|
| Recent commits | 20 default / 50 hard maximum |
| Paths returned by status | 500 |
| Files included in one diff | 50 |
| Per-file diff input | 256 KiB |
| Total diff output | 512 KiB |
| Commit subject | 512 UTF-8 bytes |
| Tool execution time | 5 seconds default / 15 seconds hard maximum |

All limits are server-owned constants or operator settings, never model-controlled. Results must state when truncated.

## Threat and regression tests

- A non-Git Workspace and a Workspace containing a valid root-level repository.
- A repository located only in a parent directory is not discovered.
- Reject `.git` file, bare repository, nested repository, linked worktree, submodule, alternates, and commondir.
- Reject symlink/junction/reparse-point substitution for `.git`, objects, refs, index, and working-tree paths.
- Malformed/corrupt HEAD, refs, packed-refs, index, pack files, and unsupported object format fail closed without writes.
- A malicious config include, gitattributes filter, external diff setting, pager, hook, credential helper, or fsmonitor setting cannot launch a process or read an external file.
- Status and diff do not modify index, refs, config, worktree, or repository metadata; verify before/after hashes and timestamps where appropriate.
- Binary and oversized files are bounded and labelled; output truncation is explicit.
- Repository text containing prompt injection is returned as data only and cannot alter policy.
- Windows CI and Ubuntu CI; manual Windows NTFS validation remains a separate gate.

## Acceptance gate

Do not register MCP tools until the repository-boundary and no-external-execution tests pass. The first Git release is read-only only. Any Git mutation requires a separate design, separate approval contract, and explicit opt-in.
