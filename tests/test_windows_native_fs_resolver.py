from __future__ import annotations

import os
import sys

import pytest

from devbridge.windows_native_fs_resolver import (
    WindowsDirectoryChain,
    _parse_absolute_local_path,
)


@pytest.mark.parametrize(
    ("path", "expected_root", "expected_parts"),
    [
        ("C:\\", "C:\\", ()),
        (r"C:\Users\dev\repo", "C:\\", ("Users", "dev", "repo")),
        ("D:\\work\\project\\", "D:\\", ("work", "project")),
    ],
)
def test_parses_plain_absolute_drive_paths(path, expected_root, expected_parts):
    assert _parse_absolute_local_path(path) == (expected_root, expected_parts)


@pytest.mark.parametrize(
    "path",
    [
        "",
        "relative\\repo",
        r"C:relative\repo",
        r"\\server\share\repo",
        r"\\?\C:\repo",
        r"\\.\C:\repo",
        "C:/repo",
        r"C:\one\\two",
        r"C:\one\..\two",
        r"C:\one\.\two",
        r"C:\one\file:stream",
        r"C:\one\CON.txt",
    ],
)
def test_rejects_noncanonical_or_unsafe_root_paths(path):
    with pytest.raises(ValueError):
        _parse_absolute_local_path(path)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_resolves_workspace_root_from_drive_root_and_retains_chain(tmp_path):
    (tmp_path / "one" / "two").mkdir(parents=True)

    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        assert chain.depth >= 2
        assert chain.volume.filesystem == "NTFS"
        assert chain.identity.volume_serial == chain._handles[0].identity.volume_serial


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_rejects_reparse_point_in_any_workspace_ancestor(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "junction-like-link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Creating directory symlinks requires unavailable Windows privileges.")

    with pytest.raises(OSError):
        WindowsDirectoryChain.open_workspace_root(link / "child")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_descend_retains_handles_and_closes_chain(tmp_path):
    (tmp_path / "one" / "two").mkdir(parents=True)
    chain = WindowsDirectoryChain.open_workspace_root(tmp_path / "one")
    original_depth = chain.depth
    chain.descend("two")
    assert chain.depth == original_depth + 1
    chain.close()
    assert chain.closed
    with pytest.raises(OSError, match="closed"):
        _ = chain.identity


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_ascend_restores_parent_handle_identity_and_depth(tmp_path):
    (tmp_path / "one" / "two").mkdir(parents=True)
    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        root_identity = chain.identity
        root_depth = chain.depth
        chain.descend("one")
        one_identity = chain.identity
        chain.descend("two")
        assert chain.depth == root_depth + 2

        chain.ascend()
        assert chain.depth == root_depth + 1
        assert chain.identity == one_identity

        chain.ascend()
        assert chain.depth == root_depth
        assert chain.identity == root_identity


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_ascend_releases_child_handle_and_allows_directory_rename(tmp_path):
    parent = tmp_path / "parent"
    moved = tmp_path / "parent-moved"
    parent.mkdir()

    with WindowsDirectoryChain.open_workspace_root(
        tmp_path,
        deny_delete_share=True,
    ) as chain:
        chain.descend("parent")
        with pytest.raises(OSError):
            os.rename(parent, moved)

        chain.ascend()
        os.rename(parent, moved)
        assert moved.is_dir()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_ascend_cannot_remove_volume_root_anchor(tmp_path):
    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        while chain.depth:
            chain.ascend()
        with pytest.raises(OSError, match="volume-root"):
            chain.ascend()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_deny_write_share_blocks_new_entries_until_chain_ascends(tmp_path):
    parent = tmp_path / "parent"
    parent.mkdir()
    target = parent / "new-file.txt"

    with WindowsDirectoryChain.open_workspace_root(
        tmp_path,
        list_access=True,
        deny_delete_share=True,
        deny_write_share=True,
    ) as chain:
        chain.descend("parent")
        with pytest.raises(OSError):
            target.write_text("blocked", encoding="utf-8")

        chain.ascend()
        target.write_text("allowed", encoding="utf-8")
        assert target.read_text(encoding="utf-8") == "allowed"
