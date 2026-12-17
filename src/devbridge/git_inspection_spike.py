"""Isolated, non-MCP Dulwich metadata spike.

This module is deliberately not composed into the server. It reads only repository
metadata and is not yet an approved filesystem security boundary.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path


_MAX_RECENT_COMMITS = 50
_MAX_GIT_METADATA_ENTRIES = 100_000


class GitInspectionSpikeError(ValueError):
    """Raised when the local Git metadata spike cannot safely inspect a repository."""


@dataclass(frozen=True, slots=True)
class GitCommitMetadata:
    commit_id: str
    author: str
    commit_time: int
    subject: str


@dataclass(frozen=True, slots=True)
class GitRepositoryMetadata:
    head_commit: str
    local_branches: tuple[str, ...]
    recent_commits: tuple[GitCommitMetadata, ...]


def _is_reparse_point(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


def _require_real_directory(path: Path, label: str) -> None:
    try:
        st = path.lstat()
    except OSError as exc:
        raise GitInspectionSpikeError(f"{label} is unavailable.") from exc
    if not stat.S_ISDIR(st.st_mode) or _is_reparse_point(st):
        raise GitInspectionSpikeError(f"{label} must be a real directory, not a link or reparse point.")


def _reject_reparse_tree(git_dir: Path) -> None:
    pending = [git_dir]
    visited = 0
    while pending:
        current = pending.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    visited += 1
                    if visited > _MAX_GIT_METADATA_ENTRIES:
                        raise GitInspectionSpikeError("Git metadata contains too many entries for this spike.")
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        raise GitInspectionSpikeError("Git metadata entry could not be inspected.") from exc
                    if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st):
                        raise GitInspectionSpikeError("Git metadata contains a symlink or reparse point.")
                    if stat.S_ISDIR(st.st_mode):
                        pending.append(Path(entry.path))
                    elif not stat.S_ISREG(st.st_mode):
                        raise GitInspectionSpikeError("Git metadata contains an unsupported filesystem entry.")
        except OSError as exc:
            raise GitInspectionSpikeError("Git metadata directory could not be inspected.") from exc


def _reject_external_metadata_references(git_dir: Path) -> None:
    for relative in ("commondir", "objects/info/alternates", "info/grafts", "shallow"):
        candidate = git_dir / relative
        try:
            candidate.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise GitInspectionSpikeError("Git metadata reference could not be inspected.") from exc
        raise GitInspectionSpikeError(f"Git metadata reference '{relative}' is not supported by this spike.")


def inspect_git_metadata_spike(
    workspace_root: str | os.PathLike[str],
    *,
    max_commits: int = 20,
) -> GitRepositoryMetadata:
    """Read HEAD, local branch refs, and a bounded commit history without Git subprocesses.

    This is an isolated spike only: it is not registered as an MCP tool and must not
    be treated as a production repository-containment boundary.
    """
    if (
        not isinstance(workspace_root, (str, os.PathLike))
        or not isinstance(max_commits, int)
        or isinstance(max_commits, bool)
        or not 1 <= max_commits <= _MAX_RECENT_COMMITS
    ):
        raise GitInspectionSpikeError("Git metadata inspection arguments are invalid.")

    root = Path(workspace_root)
    if not root.is_absolute():
        raise GitInspectionSpikeError("Workspace root must be an absolute path.")
    _require_real_directory(root, "Workspace root")

    git_dir = root / ".git"
    _require_real_directory(git_dir, "Workspace .git metadata")
    _reject_reparse_tree(git_dir)
    _reject_external_metadata_references(git_dir)
    _require_real_directory(git_dir / "objects", "Git object store")
    _require_real_directory(git_dir / "refs", "Git refs directory")

    # Imported lazily so the core application does not require Dulwich at runtime.
    from dulwich.config import ConfigDict
    from dulwich.repo import Repo

    class _ConfiglessRepo(Repo):
        """Open Git objects with an empty config; never read local/global config."""

        def get_config(self):
            return ConfigDict()

        def get_config_stack(self):
            return self.get_config()

    repo = None
    try:
        repo = _ConfiglessRepo(str(root))
        head = repo.head()
        if not isinstance(head, bytes) or len(head) not in {40, 64}:
            raise GitInspectionSpikeError("Git HEAD object ID is invalid.")

        branch_prefix = b"refs/heads/"
        branches: list[str] = []
        for ref in repo.refs.keys():
            if isinstance(ref, bytes) and ref.startswith(branch_prefix):
                name = ref[len(branch_prefix):].decode("utf-8", errors="strict")
                if not name or any(ord(char) < 0x20 for char in name):
                    raise GitInspectionSpikeError("A local Git branch name is invalid.")
                branches.append(name)

        commits: list[GitCommitMetadata] = []
        for item in repo.get_walker(order="date", max_entries=max_commits):
            commit = item.commit
            message = commit.message.decode("utf-8", errors="replace")
            subject = message.splitlines()[0][:512] if message else ""
            author = commit.author.decode("utf-8", errors="replace")[:256]
            commits.append(
                GitCommitMetadata(
                    commit_id=commit.id.decode("ascii"),
                    author=author,
                    commit_time=int(commit.commit_time),
                    subject=subject,
                )
            )

        return GitRepositoryMetadata(
            head_commit=head.decode("ascii"),
            local_branches=tuple(sorted(branches)),
            recent_commits=tuple(commits),
        )
    except GitInspectionSpikeError:
        raise
    except Exception as exc:
        raise GitInspectionSpikeError("Git metadata is malformed or unsupported.") from exc
    finally:
        if repo is not None:
            repo.close()
