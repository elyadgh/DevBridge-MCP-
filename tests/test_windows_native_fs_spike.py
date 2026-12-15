from __future__ import annotations

import os
import sys

import pytest

from devbridge.windows_native_fs_spike import (
    WindowsDirectoryHandle,
    WindowsNativeFilesystemError,
    validate_component,
)


@pytest.mark.parametrize(
    "component",
    ["src", "module.py", "folder name", "نمونه", "COM10", "CONSOLE"],
)
def test_accepts_ordinary_single_components(component):
    assert validate_component(component) == component


@pytest.mark.parametrize(
    "component",
    [
        "",
        ".",
        "..",
        "a/b",
        r"a\\b",
        "file:stream",
        "trailing.",
        "trailing ",
        "bad\x00name",
        "bad\x1fname",
        "CON",
        "con.txt",
        "NUL.log",
        "LPT1",
        "COM9.txt",
        "\ud800",
    ],
)
def test_rejects_unsafe_or_ambiguous_components(component):
    with pytest.raises(ValueError):
        validate_component(component)


def test_rejects_component_over_255_utf16_code_units():
    with pytest.raises(ValueError):
        validate_component("a" * 256)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native handle integration test.")
def test_opens_nested_directories_relative_to_held_handles(tmp_path):
    (tmp_path / "one" / "two").mkdir(parents=True)

    with WindowsDirectoryHandle.open_root(tmp_path) as root:
        with root.open_child_directory("one") as one:
            with one.open_child_directory("two") as two:
                assert root.identity.volume_serial == one.identity.volume_serial
                assert one.identity.volume_serial == two.identity.volume_serial
                assert len(two.identity.file_id) == 16


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native handle integration test.")
def test_rejects_file_when_directory_is_required(tmp_path):
    (tmp_path / "ordinary.txt").write_text("not a directory", encoding="utf-8")

    with WindowsDirectoryHandle.open_root(tmp_path) as root:
        with pytest.raises(WindowsNativeFilesystemError):
            root.open_child_directory("ordinary.txt")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native handle integration test.")
def test_rejects_directory_symlink_reparse_point(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Creating directory symlinks requires unavailable Windows privileges.")

    with WindowsDirectoryHandle.open_root(tmp_path) as root:
        with pytest.raises(WindowsNativeFilesystemError, match="Reparse"):
            root.open_child_directory("link")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native handle integration test.")
def test_rejects_reparse_point_workspace_root(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "root-link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Creating directory symlinks requires unavailable Windows privileges.")

    with pytest.raises(WindowsNativeFilesystemError, match="Reparse"):
        WindowsDirectoryHandle.open_root(link)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native handle integration test.")
def test_closed_handle_cannot_be_reused(tmp_path):
    (tmp_path / "child").mkdir()
    root = WindowsDirectoryHandle.open_root(tmp_path)
    root.close()
    assert root.closed
    with pytest.raises(WindowsNativeFilesystemError, match="closed"):
        root.open_child_directory("child")
