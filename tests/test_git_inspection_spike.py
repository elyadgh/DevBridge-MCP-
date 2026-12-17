from __future__ import annotations

import os
from pathlib import Path

import pytest
from dulwich import porcelain
from dulwich.config import ConfigFile
from dulwich.repo import Repo

from devbridge.git_inspection_spike import (
    GitInspectionSpikeError,
    inspect_git_metadata_spike,
)


def make_repository(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    repo = Repo.init(str(path), default_branch=b"main")
    repo.close()
    (path / "README.md").write_text("first\n", encoding="utf-8")
    porcelain.add(str(path), paths=["README.md"])
    porcelain.commit(
        str(path),
        message=b"First commit\n",
        author=b"DevBridge Test <test@example.invalid>",
        committer=b"DevBridge Test <test@example.invalid>",
    )
    return path


def test_metadata_spike_reads_head_branches_and_bounded_commit_history(tmp_path):
    root = make_repository(tmp_path / "project")

    snapshot = inspect_git_metadata_spike(root)

    assert len(snapshot.head_commit) in {40, 64}
    assert snapshot.local_branches == ("main",)
    assert len(snapshot.recent_commits) == 1
    assert snapshot.recent_commits[0].commit_id == snapshot.head_commit
    assert snapshot.recent_commits[0].subject == "First commit"
    assert snapshot.recent_commits[0].author.startswith("DevBridge Test")


def test_metadata_spike_rejects_non_absolute_workspace_root(tmp_path):
    with pytest.raises(GitInspectionSpikeError, match="absolute"):
        inspect_git_metadata_spike("relative-workspace")


def test_metadata_spike_rejects_gitfile_and_does_not_discover_parent_repo(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / ".git").write_text("gitdir: C:/outside/repo\n", encoding="utf-8")
    with pytest.raises(GitInspectionSpikeError, match="real directory"):
        inspect_git_metadata_spike(root)

    parent = tmp_path / "parent"
    parent.mkdir()
    make_repository(parent / "nested")
    with pytest.raises(GitInspectionSpikeError, match="unavailable"):
        inspect_git_metadata_spike(parent)


@pytest.mark.parametrize("marker", ["commondir", "objects/info/alternates", "info/grafts", "shallow"])
def test_metadata_spike_rejects_external_metadata_references(tmp_path, marker):
    root = make_repository(tmp_path / "project")
    marker_path = root / ".git" / marker
    marker_path.parent.mkdir(parents=True, exist_ok=True)
    marker_path.write_text("C:/outside/metadata\n", encoding="utf-8")

    with pytest.raises(GitInspectionSpikeError, match="not supported"):
        inspect_git_metadata_spike(root)


def test_metadata_spike_does_not_load_git_config_or_external_includes(tmp_path, monkeypatch):
    root = make_repository(tmp_path / "project")
    config_path = root / ".git" / "config"
    config_path.write_text(
        '[include]\n\tpath = "C:/outside/should-not-be-read"\n',
        encoding="utf-8",
    )

    def fail_if_config_is_loaded(cls, *args, **kwargs):
        raise AssertionError("Git config must not be loaded by the metadata spike.")

    monkeypatch.setattr(ConfigFile, "from_path", classmethod(fail_if_config_is_loaded))

    snapshot = inspect_git_metadata_spike(root)
    assert snapshot.local_branches == ("main",)


def test_metadata_spike_does_not_modify_git_metadata(tmp_path):
    root = make_repository(tmp_path / "project")
    metadata_paths = [
        root / ".git" / "HEAD",
        root / ".git" / "config",
        root / ".git" / "index",
        root / ".git" / "refs" / "heads" / "main",
    ]
    before = {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in metadata_paths
        if path.exists()
    }

    inspect_git_metadata_spike(root)

    after = {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in metadata_paths
        if path.exists()
    }
    assert after == before


def test_metadata_spike_rejects_reparse_git_directory_when_symlink_supported(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    external = make_repository(tmp_path / "external")
    try:
        os.symlink(external / ".git", root / ".git", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable in this CI environment.")

    with pytest.raises(GitInspectionSpikeError, match="real directory"):
        inspect_git_metadata_spike(root)


@pytest.mark.parametrize("limit", [0, 51, True])
def test_metadata_spike_rejects_invalid_commit_limits(tmp_path, limit):
    root = make_repository(tmp_path / "project")
    with pytest.raises(GitInspectionSpikeError, match="arguments"):
        inspect_git_metadata_spike(root, max_commits=limit)


def test_metadata_spike_rejects_reparse_workspace_root_when_symlink_supported(tmp_path):
    real_root = make_repository(tmp_path / "real-project")
    alias = tmp_path / "workspace-alias"
    try:
        os.symlink(real_root, alias, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable in this CI environment.")

    with pytest.raises(GitInspectionSpikeError, match="Workspace root"):
        inspect_git_metadata_spike(alias)


def test_metadata_spike_never_executes_gitattributes_process_filter(tmp_path, monkeypatch):
    import subprocess

    root = make_repository(tmp_path / "project")
    (root / ".gitattributes").write_text("* filter=external-command\n", encoding="utf-8")
    (root / ".git" / "config").write_text(
        '[filter "external-command"]\n'
        'process = "must-never-be-started"\n'
        'required = true\n',
        encoding="utf-8",
    )

    def fail_if_process_starts(*args, **kwargs):
        raise AssertionError("The metadata spike must never launch a filter process.")

    monkeypatch.setattr(subprocess, "Popen", fail_if_process_starts)

    snapshot = inspect_git_metadata_spike(root)
    assert snapshot.local_branches == ("main",)


@pytest.mark.parametrize("relative_dir", ["refs/heads", "objects/aa"])
def test_metadata_spike_rejects_nested_reparse_points(tmp_path, relative_dir):
    root = make_repository(tmp_path / "project")
    target = tmp_path / "outside-metadata"
    target.write_text("not git metadata", encoding="utf-8")
    link = root / ".git" / relative_dir / "external-entry"
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable in this CI environment.")

    with pytest.raises(GitInspectionSpikeError, match="symlink or reparse point"):
        inspect_git_metadata_spike(root)


def test_metadata_spike_bounds_recursive_metadata_scan(tmp_path, monkeypatch):
    from devbridge import git_inspection_spike

    root = make_repository(tmp_path / "project")
    monkeypatch.setattr(git_inspection_spike, "_MAX_GIT_METADATA_ENTRIES", 1)

    with pytest.raises(GitInspectionSpikeError, match="too many entries"):
        inspect_git_metadata_spike(root)
