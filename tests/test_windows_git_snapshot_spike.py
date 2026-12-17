from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from dulwich import porcelain
from dulwich.repo import Repo

from devbridge import windows_git_snapshot_spike as snapshot_module
from devbridge.git_inspection_spike import GitInspectionSpikeError
from devbridge.windows_git_snapshot_spike import (
    WindowsGitSnapshotError,
    create_windows_git_metadata_snapshot,
    inspect_git_metadata_via_windows_snapshot,
)
from devbridge.windows_private_state import WindowsPrivateStateDirectory


def open_private_state(tmp_path: Path):
    local_app_data = tmp_path / "localappdata"
    local_app_data.mkdir(parents=True, exist_ok=True)
    return WindowsPrivateStateDirectory.open_under(local_app_data)


def make_repository(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    repo = Repo.init(str(path), default_branch=b"main")
    repo.close()
    (path / "README.md").write_text("snapshot test\n", encoding="utf-8")
    porcelain.add(str(path), paths=["README.md"])
    porcelain.commit(
        str(path),
        message=b"Snapshot test commit\n",
        author=b"DevBridge Test <test@example.invalid>",
        committer=b"DevBridge Test <test@example.invalid>",
    )
    return path


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_private_snapshot_inspects_head_branches_and_commit_history(tmp_path):
    workspace = make_repository(tmp_path / "workspace")
    with open_private_state(tmp_path) as state:
        metadata = inspect_git_metadata_via_windows_snapshot(workspace, state)

        assert len(metadata.head_commit) in {40, 64}
        assert metadata.local_branches == ("main",)
        assert metadata.recent_commits[0].commit_id == metadata.head_commit
        assert metadata.recent_commits[0].subject == "Snapshot test commit"
        assert list(state.path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_contains_only_required_git_metadata_and_never_config(tmp_path):
    workspace = make_repository(tmp_path / "workspace")
    config = workspace / ".git" / "config"
    config.write_text(
        '[include]\n\tpath = "C:/outside/config.ini"\n'
        '[filter "external"]\n\tprocess = "must-not-run"\n',
        encoding="utf-8",
    )

    with open_private_state(tmp_path) as state:
        with create_windows_git_metadata_snapshot(workspace, state) as snapshot_root:
            git_dir = snapshot_root / ".git"
            assert (git_dir / "HEAD").is_file()
            assert (git_dir / "refs").is_dir()
            assert (git_dir / "objects").is_dir()
            assert not (git_dir / "config").exists()
            assert not (git_dir / "hooks").exists()
            assert not (git_dir / "index").exists()
            assert not (git_dir / "info").exists()
            assert not (git_dir / "objects" / "info").exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_does_not_modify_source_git_metadata(tmp_path):
    workspace = make_repository(tmp_path / "workspace")
    git_dir = workspace / ".git"
    tracked = [
        git_dir / "HEAD",
        git_dir / "config",
        git_dir / "refs" / "heads" / "main",
    ]
    before = {p.relative_to(workspace).as_posix(): p.read_bytes() for p in tracked if p.exists()}

    with open_private_state(tmp_path) as state:
        inspect_git_metadata_via_windows_snapshot(workspace, state)

    after = {p.relative_to(workspace).as_posix(): p.read_bytes() for p in tracked if p.exists()}
    assert after == before


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_rejects_external_object_alternates_and_cleans_up(tmp_path):
    workspace = make_repository(tmp_path / "workspace")
    info = workspace / ".git" / "objects" / "info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "alternates").write_text("C:/outside/objects\n", encoding="utf-8")

    with open_private_state(tmp_path) as state:
        with pytest.raises(WindowsGitSnapshotError, match="alternates"):
            inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert list(state.path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_rejects_reparse_points_inside_required_git_tree(tmp_path):
    workspace = make_repository(tmp_path / "workspace")
    external = tmp_path / "external-ref"
    external.write_text("ref: refs/heads/main\n", encoding="utf-8")
    link = workspace / ".git" / "refs" / "heads" / "external"
    try:
        os.symlink(external, link)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable in this CI environment.")

    with open_private_state(tmp_path) as state:
        with pytest.raises(WindowsGitSnapshotError):
            inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert list(state.path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_rejects_file_identity_mismatch_after_enumeration(tmp_path, monkeypatch):
    workspace = make_repository(tmp_path / "workspace")
    decoy = workspace / ".git" / "HEAD-decoy"
    decoy.write_bytes((workspace / ".git" / "HEAD").read_bytes())
    original = snapshot_module.WindowsOpenedFile.open_relative.__func__

    def open_decoy_for_head(cls, parent_chain, leaf_name, *, max_file_size):
        if leaf_name == "HEAD":
            leaf_name = "HEAD-decoy"
        return original(cls, parent_chain, leaf_name, max_file_size=max_file_size)

    monkeypatch.setattr(
        snapshot_module.WindowsOpenedFile,
        "open_relative",
        classmethod(open_decoy_for_head),
    )

    with open_private_state(tmp_path) as state:
        with pytest.raises(WindowsGitSnapshotError, match="identity"):
            inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert list(state.path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_rejects_source_tree_change_during_copy(tmp_path, monkeypatch):
    workspace = make_repository(tmp_path / "workspace")
    original = snapshot_module._copy_tree

    def copy_then_add_ref(chain, destination, relative_prefix, counters, source_handles, **kwargs):
        result = original(
            chain,
            destination,
            relative_prefix,
            counters,
            source_handles,
            **kwargs,
        )
        if relative_prefix == "refs":
            new_ref = workspace / ".git" / "refs" / "heads" / "created-during-copy"
            new_ref.write_text("0000000000000000000000000000000000000000\n", encoding="ascii")
        return result

    monkeypatch.setattr(snapshot_module, "_copy_tree", copy_then_add_ref)

    with open_private_state(tmp_path) as state:
        with pytest.raises(WindowsGitSnapshotError, match="changed during snapshot"):
            inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert list(state.path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_file_size_limits_fail_closed_and_cleanup(tmp_path, monkeypatch):
    workspace = make_repository(tmp_path / "workspace")
    monkeypatch.setattr(snapshot_module, "MAX_GIT_SNAPSHOT_FILE_BYTES", 1)

    with open_private_state(tmp_path) as state:
        with pytest.raises(WindowsGitSnapshotError, match="per-file"):
            inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert list(state.path.iterdir()) == []


def test_windows_snapshot_fails_closed_on_non_windows_hosts(tmp_path):
    if sys.platform == "win32":
        pytest.skip("This test validates the non-Windows fail-closed branch.")
    with pytest.raises(OSError, match="Windows NTFS"):
        inspect_git_metadata_via_windows_snapshot(tmp_path, None)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
@pytest.mark.parametrize("marker", ["commondir", "shallow", "info/grafts"])
def test_snapshot_rejects_unsupported_git_markers_and_cleans_up(tmp_path, marker):
    workspace = make_repository(tmp_path / "workspace")
    marker_path = workspace / ".git" / marker
    marker_path.parent.mkdir(parents=True, exist_ok=True)
    marker_path.write_text("unsupported\n", encoding="utf-8")

    with open_private_state(tmp_path) as state:
        with pytest.raises(WindowsGitSnapshotError):
            inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert list(state.path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_total_size_limit_fails_closed_and_cleans_up(tmp_path, monkeypatch):
    workspace = make_repository(tmp_path / "workspace")
    monkeypatch.setattr(snapshot_module, "MAX_GIT_SNAPSHOT_TOTAL_BYTES", 1)

    with open_private_state(tmp_path) as state:
        with pytest.raises(WindowsGitSnapshotError, match="total snapshot size"):
            inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert list(state.path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_snapshot_rejects_hard_linked_ref_files(tmp_path):
    workspace = make_repository(tmp_path / "workspace")
    source = workspace / ".git" / "refs" / "heads" / "main"
    alias = workspace / ".git" / "refs" / "heads" / "main-alias"
    try:
        os.link(source, alias)
    except OSError:
        pytest.skip("Hard-link creation is unavailable in this CI environment.")

    with open_private_state(tmp_path) as state:
        with pytest.raises(WindowsGitSnapshotError, match="Hard-linked"):
            inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert list(state.path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE snapshot test.")
def test_private_snapshot_files_are_locked_during_dulwich_inspection(tmp_path, monkeypatch):
    workspace = make_repository(tmp_path / "workspace")
    original = snapshot_module.inspect_git_metadata_spike

    def try_mutation(snapshot_root, *, max_commits=20):
        head = snapshot_root / ".git" / "HEAD"
        with pytest.raises(OSError):
            head.write_text("ref: refs/heads/another-branch-with-longer-name\n", encoding="ascii")
        return original(snapshot_root, max_commits=max_commits)

    monkeypatch.setattr(snapshot_module, "inspect_git_metadata_spike", try_mutation)

    with open_private_state(tmp_path) as state:
        metadata = inspect_git_metadata_via_windows_snapshot(workspace, state)
        assert metadata.local_branches == ("main",)
        assert list(state.path.iterdir()) == []



def _load_manual_windows_snapshot_validation():
    from importlib.util import module_from_spec, spec_from_file_location

    script_path = (
        Path(__file__).parents[1]
        / "scripts"
        / "manual_windows_git_snapshot_validation.py"
    )
    spec = spec_from_file_location("manual_windows_git_snapshot_validation", script_path)
    assert spec is not None and spec.loader is not None
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_manual_windows_snapshot_validation_script_is_importable():
    module = _load_manual_windows_snapshot_validation()
    assert callable(module.validate)


def test_manual_windows_snapshot_validation_fails_closed_off_windows():
    if sys.platform == "win32":
        pytest.skip("This test validates the non-Windows guard.")
    module = _load_manual_windows_snapshot_validation()
    with pytest.raises(RuntimeError, match="must run on Windows"):
        module._require_local_ntfs(Path.cwd())
