from __future__ import annotations

import sys

import pytest

from devbridge.windows_native_api import WindowsNativeFilesystemError
from devbridge.windows_process_cwd_spike import WindowsWorkingDirectoryPin

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The working-directory HANDLE pin requires Windows.",
)


def test_pins_workspace_relative_directory_and_exposes_stable_identity(tmp_path):
    workspace = tmp_path / "workspace"
    nested = workspace / "src" / "package"
    nested.mkdir(parents=True)

    with WindowsWorkingDirectoryPin.open(workspace, "src\\package") as pin:
        assert pin.workspace_root == str(workspace)
        assert pin.relative_path == "src\\package"
        assert pin.absolute_path == str(nested)
        assert len(pin.identity_chain) == pin.chain.depth + 1
        pin.assert_identity(pin.identity_chain)
        assert pin.closed is False

    assert pin.closed is True
    with pytest.raises(WindowsNativeFilesystemError, match="already closed"):
        pin.assert_identity(pin.identity_chain)


def test_held_directory_chain_denies_rename_until_pin_is_closed(tmp_path):
    workspace = tmp_path / "workspace"
    directory = workspace / "build"
    workspace.mkdir()
    directory.mkdir()
    moved = workspace / "build-moved"

    pin = WindowsWorkingDirectoryPin.open(workspace, "build")
    try:
        with pytest.raises(OSError):
            directory.rename(moved)
    finally:
        pin.close()

    directory.rename(moved)
    assert moved.is_dir()


def test_same_path_with_replaced_directory_has_a_different_identity_chain(tmp_path):
    workspace = tmp_path / "workspace"
    directory = workspace / "output"
    old_directory = workspace / "output-old"
    workspace.mkdir()
    directory.mkdir()

    original = WindowsWorkingDirectoryPin.open(workspace, "output")
    expected_identity = original.identity_chain
    original.close()

    directory.rename(old_directory)
    directory.mkdir()
    replacement = WindowsWorkingDirectoryPin.open(workspace, "output")
    try:
        assert replacement.identity_chain != expected_identity
        with pytest.raises(WindowsNativeFilesystemError, match="identity chain changed"):
            replacement.assert_identity(expected_identity)
    finally:
        replacement.close()


@pytest.mark.parametrize(
    "relative_path",
    [
        "..",
        ".",
        "\\outside",
        "C:\\outside",
        "src/../outside",
        "src\\..\\outside",
        "src\\",
        "src\\\\package",
    ],
)
def test_rejects_non_relative_or_ambiguous_working_directory_paths(tmp_path, relative_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with pytest.raises(ValueError):
        WindowsWorkingDirectoryPin.open(workspace, relative_path)
