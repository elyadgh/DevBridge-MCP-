"""Manual smoke validation for the Windows NTFS Git metadata snapshot spike.

Run only against a disposable directory on a local NTFS volume. The script creates
and deletes a temporary Git repository and a private DevBridge state directory
inside the supplied validation root. It never touches an existing repository.
"""

from __future__ import annotations

import argparse
import ctypes
import sys
import tempfile
from pathlib import Path

from dulwich import porcelain
from dulwich.repo import Repo

from devbridge.windows_git_snapshot_spike import (
    create_windows_git_metadata_snapshot,
    inspect_git_metadata_via_windows_snapshot,
)
from devbridge.windows_private_state import WindowsPrivateStateDirectory


def _require_local_ntfs(path: Path) -> None:
    if sys.platform != "win32":
        raise RuntimeError("This validation must run on Windows.")
    if not path.is_absolute() or not path.is_dir():
        raise ValueError("The validation root must be an existing absolute directory.")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_volume_path = kernel32.GetVolumePathNameW
    get_volume_path.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    get_volume_path.restype = ctypes.c_int
    get_drive_type = kernel32.GetDriveTypeW
    get_drive_type.argtypes = [ctypes.c_wchar_p]
    get_drive_type.restype = ctypes.c_uint32
    get_volume_info = kernel32.GetVolumeInformationW
    get_volume_info.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_wchar_p,
        ctypes.c_uint32,
    ]
    get_volume_info.restype = ctypes.c_int
    volume_root = ctypes.create_unicode_buffer(32768)
    if not get_volume_path(str(path), volume_root, len(volume_root)):
        raise ctypes.WinError(ctypes.get_last_error())
    if get_drive_type(volume_root.value) != 3:  # DRIVE_FIXED
        raise RuntimeError("The validation root must be on a fixed local drive.")
    filesystem = ctypes.create_unicode_buffer(64)
    serial = ctypes.c_uint32()
    max_component = ctypes.c_uint32()
    flags = ctypes.c_uint32()
    if not get_volume_info(
        volume_root.value,
        None,
        0,
        ctypes.byref(serial),
        ctypes.byref(max_component),
        ctypes.byref(flags),
        filesystem,
        len(filesystem),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    if filesystem.value.casefold() != "ntfs":
        raise RuntimeError(
            f"Expected local NTFS; detected {filesystem.value or 'unknown filesystem'}."
        )


def _create_test_repository(workspace: Path) -> None:
    repo = Repo.init(str(workspace), default_branch=b"main")
    repo.close()
    (workspace / "README.md").write_text(
        "DevBridge Windows Git snapshot validation\n",
        encoding="utf-8",
    )
    porcelain.add(str(workspace), paths=["README.md"])
    porcelain.commit(
        str(workspace),
        message=b"Manual snapshot validation\n",
        author=b"DevBridge Validation <validation@example.invalid>",
        committer=b"DevBridge Validation <validation@example.invalid>",
    )


def validate(validation_root: Path) -> None:
    _require_local_ntfs(validation_root)
    with tempfile.TemporaryDirectory(
        prefix="devbridge-git-snapshot-validation-",
        dir=validation_root,
    ) as temporary:
        sandbox = Path(temporary)
        workspace = sandbox / "workspace"
        workspace.mkdir()
        _create_test_repository(workspace)

        local_app_data = sandbox / "localappdata"
        local_app_data.mkdir()
        metadata_paths = (
            workspace / ".git" / "HEAD",
            workspace / ".git" / "config",
            workspace / ".git" / "refs" / "heads" / "main",
        )
        before = {
            f"{path.name}:{index}": path.read_bytes()
            for index, path in enumerate(metadata_paths)
            if path.exists()
        }

        with WindowsPrivateStateDirectory.open_under(local_app_data) as private_state:
            with create_windows_git_metadata_snapshot(workspace, private_state) as snapshot_root:
                snapshot_git = snapshot_root / ".git"
                assert (snapshot_git / "HEAD").is_file()
                assert (snapshot_git / "refs").is_dir()
                assert (snapshot_git / "objects").is_dir()
                assert not (snapshot_git / "config").exists()
                assert not (snapshot_git / "hooks").exists()
                assert not (snapshot_git / "index").exists()
                assert not (snapshot_git / "info").exists()
                assert not (snapshot_git / "objects" / "info").exists()

            result = inspect_git_metadata_via_windows_snapshot(workspace, private_state)
            assert result.local_branches == ("main",)
            assert result.recent_commits
            assert result.recent_commits[0].subject == "Manual snapshot validation"
            assert result.recent_commits[0].commit_id == result.head_commit
            assert list(private_state.path.iterdir()) == []

        after = {
            f"{path.name}:{index}": path.read_bytes()
            for index, path in enumerate(metadata_paths)
            if path.exists()
        }
        assert after == before, "The source Git metadata changed during read-only validation."

    print("PASS: Windows native HANDLE snapshot and Dulwich inspection completed on NTFS.")
    print("PASS: .git/config, hooks, index, and .git/info were not copied.")
    print("PASS: source metadata remained unchanged and temporary private state was cleaned.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ntfs-root",
        required=True,
        type=Path,
        help="Existing directory on a local NTFS volume; only temporary test data is created here.",
    )
    args = parser.parse_args()
    try:
        validate(args.ntfs_root.resolve(strict=True))
    except Exception as exc:
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
