from __future__ import annotations

import os
import sys

import pytest

from devbridge.windows_native_fs_leaf import (
    open_workspace_file,
    parse_relative_file_path,
)
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain


@pytest.mark.parametrize(
    ("path", "parents", "leaf"),
    [
        ("file.txt", (), "file.txt"),
        ("nested" + chr(92) + "deep" + chr(92) + "file.txt", ("nested", "deep"), "file.txt"),
    ],
)
def test_parses_relative_file_path(path, parents, leaf):
    assert parse_relative_file_path(path) == (parents, leaf)


@pytest.mark.parametrize(
    "path",
    [
        "",
        chr(92) + "rooted.txt",
        "/rooted.txt",
        "nested//file.txt",
        "nested" + chr(92),
        "nested" + chr(92) + ".." + chr(92) + "file.txt",
        "nested" + chr(92) + "file.txt:stream",
        "nested/file.txt",
    ],
)
def test_rejects_unsafe_relative_file_paths(path):
    with pytest.raises(ValueError):
        parse_relative_file_path(path)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_opens_nested_regular_file_by_held_parent_handles(tmp_path):
    target_dir = tmp_path / "one" / "two"
    target_dir.mkdir(parents=True)
    target = target_dir / "sample.txt"
    target.write_text("hello", encoding="utf-8")

    relative = "one" + chr(92) + "two" + chr(92) + "sample.txt"
    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with open_workspace_file(chain, relative) as opened:
            assert opened.info.size == 5
            assert opened.info.link_count == 1
            assert len(opened.info.identity.file_id) == 16
            assert opened.info.identity.volume_serial == chain._handles[0].identity.volume_serial


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_rejects_directory_as_file_leaf(tmp_path):
    (tmp_path / "folder").mkdir()
    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with pytest.raises(OSError, match="directory"):
            open_workspace_file(chain, "folder")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_rejects_hard_linked_file(tmp_path):
    original = tmp_path / "original.txt"
    alias = tmp_path / "alias.txt"
    original.write_text("data", encoding="utf-8")
    try:
        os.link(original, alias)
    except OSError as exc:
        pytest.skip(f"Hard-link creation is unavailable on this runner: {exc}")

    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with pytest.raises(OSError, match="hard-link"):
            open_workspace_file(chain, "original.txt")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_rejects_reparse_point_leaf(tmp_path):
    target = tmp_path / "target.txt"
    link = tmp_path / "link.txt"
    target.write_text("data", encoding="utf-8")
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Creating file symlinks requires unavailable Windows privileges.")

    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with pytest.raises(OSError, match="Reparse-point"):
            open_workspace_file(chain, "link.txt")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_file_handle_closes_deterministically(tmp_path):
    (tmp_path / "sample.txt").write_text("data", encoding="utf-8")
    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        opened = open_workspace_file(chain, "sample.txt")
        assert not opened.closed
        opened.close()
        opened.close()
        assert opened.closed
        with pytest.raises(OSError, match="closed"):
            _ = opened.info
