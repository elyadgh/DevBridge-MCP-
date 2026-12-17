from __future__ import annotations

import os
import sys

import pytest

from devbridge.windows_native_fs_leaf import (
    MAX_FILE_READ_HARD_LIMIT,
    MAX_FILE_READ_SIZE,
    _validate_max_file_size,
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


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_held_parent_handle_survives_directory_path_replacement(tmp_path):
    workspace = tmp_path / "workspace"
    parent = workspace / "parent"
    moved_parent = workspace / "parent-moved"
    workspace.mkdir()
    parent.mkdir()
    original_file = parent / "marker.txt"
    original_file.write_text("original-object-content", encoding="utf-8")

    with WindowsDirectoryChain.open_workspace_root(workspace) as chain:
        chain.descend("parent")
        with open_workspace_file(chain, "marker.txt") as before:
            original_identity = before.info.identity
            original_size = before.info.size

        os.rename(parent, moved_parent)
        parent.mkdir()
        (parent / "marker.txt").write_text("decoy", encoding="utf-8")

        # The path now names a different directory. The retained parent HANDLE
        # must still resolve the original directory object.
        with open_workspace_file(chain, "marker.txt") as after:
            assert after.info.identity == original_identity
            assert after.info.size == original_size


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_held_parent_handle_survives_reparse_point_swap(tmp_path):
    workspace = tmp_path / "workspace"
    parent = workspace / "parent"
    moved_parent = workspace / "parent-moved"
    outside = workspace / "outside"
    workspace.mkdir()
    parent.mkdir()
    outside.mkdir()
    (parent / "marker.txt").write_text("inside-original", encoding="utf-8")
    (outside / "marker.txt").write_text("outside-decoy", encoding="utf-8")

    with WindowsDirectoryChain.open_workspace_root(workspace) as chain:
        chain.descend("parent")
        with open_workspace_file(chain, "marker.txt") as before:
            original_identity = before.info.identity

        os.rename(parent, moved_parent)
        try:
            parent.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"Creating directory symlinks is unavailable: {exc}")

        # The textual parent path is now a symlink to another directory.
        # Opening relative to the already-held directory handle must not follow it.
        with open_workspace_file(chain, "marker.txt") as after:
            assert after.info.identity == original_identity


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_leaf_reparse_point_swapped_in_after_root_open_is_rejected(tmp_path):
    leaf = tmp_path / "leaf.txt"
    moved_leaf = tmp_path / "leaf-original.txt"
    outside = tmp_path / "outside.txt"
    leaf.write_text("original-leaf", encoding="utf-8")
    outside.write_text("outside-target", encoding="utf-8")

    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        os.rename(leaf, moved_leaf)
        try:
            leaf.symlink_to(outside)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"Creating file symlinks is unavailable: {exc}")

        with pytest.raises(OSError, match="Reparse-point"):
            open_workspace_file(chain, "leaf.txt")



@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_reads_exact_bytes_and_explicit_offsets_from_held_handle(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"0123456789")

    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with open_workspace_file(chain, "sample.bin") as opened:
            assert opened.read_at(0, 4) == b"0123"
            assert opened.read_at(4, 3) == b"456"
            assert opened.read_at(8, 8) == b"89"
            assert opened.read_at(10, 8) == b""
            assert opened.read_at(0, 0) == b""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
@pytest.mark.parametrize(
    ("offset", "max_bytes"),
    [
        (-1, 1),
        (0, -1),
        (0, 64 * 1024 + 1),
        (1024 * 1024, 1),
        (1024 * 1024 - 1, 2),
    ],
)
def test_rejects_out_of_bounds_or_unbounded_read_requests(tmp_path, offset, max_bytes):
    (tmp_path / "sample.bin").write_bytes(b"small")
    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with open_workspace_file(chain, "sample.bin") as opened:
            with pytest.raises(ValueError):
                opened.read_at(offset, max_bytes)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_rejects_files_larger_than_read_policy_limit(tmp_path):
    (tmp_path / "large.bin").write_bytes(b"x" * (1024 * 1024 + 1))
    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with open_workspace_file(chain, "large.bin") as opened:
            with pytest.raises(OSError, match="larger than"):
                opened.read_at(0, 1)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_read_handle_denies_new_write_and_delete_opens(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"stable")
    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with open_workspace_file(chain, "sample.bin") as opened:
            assert opened.read_at(0, 16) == b"stable"
            with pytest.raises(OSError):
                target.open("r+b")
            with pytest.raises(OSError):
                target.rename(tmp_path / "renamed.bin")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_existing_writer_prevents_read_handle_open(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"stable")
    with target.open("r+b"):
        with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
            with pytest.raises(OSError):
                open_workspace_file(chain, "sample.bin")



@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE hard-link race regression test.")
def test_held_read_handle_blocks_or_detects_hard_link_topology_change(tmp_path):
    original = tmp_path / "original.txt"
    alias = tmp_path / "alias.txt"
    original.write_text("stable-content", encoding="utf-8")

    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with open_workspace_file(chain, "original.txt") as opened:
            try:
                os.link(original, alias)
            except OSError as exc:
                # The read handle intentionally omits FILE_SHARE_DELETE. NTFS
                # may therefore deny the namespace operation while it is held.
                if getattr(exc, "winerror", None) not in {5, 32, 33}:
                    pytest.skip(f"Hard-link topology operation is unavailable: {exc}")
                assert not alias.exists()
                opened.verify_unchanged()
            else:
                # If the filesystem permits the link operation, the held-handle
                # metadata recheck must notice the changed link count.
                with pytest.raises(OSError, match="hard-link"):
                    opened.verify_unchanged()

        if alias.exists():
            with pytest.raises(OSError, match="hard-link"):
                open_workspace_file(chain, "alias.txt")


@pytest.mark.parametrize("value", [True, False, 0, -1, 1.5, "1024", MAX_FILE_READ_HARD_LIMIT + 1])
def test_rejects_invalid_explicit_file_read_caps(value):
    with pytest.raises(ValueError, match="max_file_size"):
        _validate_max_file_size(value)


def test_default_file_read_cap_remains_one_mib():
    assert MAX_FILE_READ_SIZE == 1024 * 1024
    assert _validate_max_file_size(MAX_FILE_READ_SIZE) == MAX_FILE_READ_SIZE
    assert _validate_max_file_size(MAX_FILE_READ_HARD_LIMIT) == MAX_FILE_READ_HARD_LIMIT


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_explicit_larger_file_read_cap_reads_above_default_limit(tmp_path):
    target = tmp_path / "large.bin"
    payload = b"x" * (MAX_FILE_READ_SIZE + 17)
    target.write_bytes(payload)

    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with open_workspace_file(
            chain,
            "large.bin",
            max_file_size=2 * MAX_FILE_READ_SIZE,
        ) as opened:
            assert opened.info.size == len(payload)
            assert opened.read_at(MAX_FILE_READ_SIZE, 17) == b"x" * 17


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native filesystem integration test.")
def test_explicit_file_read_cap_rejects_file_above_requested_limit(tmp_path):
    target = tmp_path / "large.bin"
    target.write_bytes(b"x" * 1024)

    with WindowsDirectoryChain.open_workspace_root(tmp_path) as chain:
        with open_workspace_file(chain, "large.bin", max_file_size=512) as opened:
            with pytest.raises(OSError, match="larger than 512"):
                opened.read_at(0, 1)


def test_open_relative_validates_explicit_cap_before_platform_check():
    from devbridge.windows_native_fs_leaf import WindowsOpenedFile

    with pytest.raises(ValueError, match="max_file_size"):
        WindowsOpenedFile.open_relative(None, "file.txt", max_file_size=MAX_FILE_READ_HARD_LIMIT + 1)
