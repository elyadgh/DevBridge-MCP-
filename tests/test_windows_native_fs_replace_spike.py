from __future__ import annotations

import hashlib
import os
import sys

import pytest

from devbridge.windows_native_fs_create import WindowsStagedFile
from devbridge.windows_native_fs_replace_spike import (
    WindowsDirectoryChain,
    replace_with_backup_spike,
)

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The handle-relative replacement spike requires Windows local NTFS.",
)


def test_handle_relative_replace_preserves_original_backup_and_publishes_new_target(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "settings.txt"
    old = b"old configuration\n"
    new = "new configuration\nسلام".encode("utf-8")
    target.write_bytes(old)

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        result = replace_with_backup_spike(
            parent,
            target.name,
            new,
            stage_name=".__devbridge_replace_stage__" + "a" * 32,
            backup_name=".__devbridge_replace_backup__" + "b" * 32,
        )

    backup = root / result.backup_name
    assert target.read_bytes() == new
    assert backup.read_bytes() == old
    assert result.original_sha256 == hashlib.sha256(old).hexdigest()
    assert result.replacement_sha256 == hashlib.sha256(new).hexdigest()
    assert result.original_identity != result.replacement_identity


def test_interruption_after_backup_leaves_recoverable_backup_and_stage(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "document.txt"
    old = b"original bytes"
    new = b"approved replacement"
    target.write_bytes(old)
    stage_name = ".__devbridge_replace_stage__" + "c" * 32
    backup_name = ".__devbridge_replace_backup__" + "d" * 32

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with pytest.raises(RuntimeError, match="Simulated interruption"):
            replace_with_backup_spike(
                parent,
                target.name,
                new,
                stage_name=stage_name,
                backup_name=backup_name,
                stop_after_backup=True,
            )

    assert not target.exists()
    assert (root / backup_name).read_bytes() == old
    assert (root / stage_name).read_bytes() == new


def test_backup_name_collision_fails_without_moving_original(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "notes.txt"
    old = b"keep me"
    target.write_bytes(old)
    backup_name = ".__devbridge_replace_backup__" + "e" * 32
    (root / backup_name).write_bytes(b"unrelated object")

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with pytest.raises(OSError):
            replace_with_backup_spike(
                parent,
                target.name,
                b"new bytes",
                backup_name=backup_name,
            )

    assert target.read_bytes() == old
    assert (root / backup_name).read_bytes() == b"unrelated object"


def test_target_collision_after_backup_is_never_overwritten(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "report.txt"
    old = b"original report"
    decoy = b"unrelated object created during the name gap"
    target.write_bytes(old)
    stage_name = ".__devbridge_replace_stage__" + "f" * 32
    backup_name = ".__devbridge_replace_backup__" + "1" * 32
    original_publish = WindowsStagedFile.publish_no_replace

    def create_collision_then_publish(self, parent, target_name):
        (root / target_name).write_bytes(decoy)
        return original_publish(self, parent, target_name)

    monkeypatch.setattr(
        WindowsStagedFile,
        "publish_no_replace",
        create_collision_then_publish,
    )

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with pytest.raises(OSError):
            replace_with_backup_spike(
                parent,
                target.name,
                b"new report",
                stage_name=stage_name,
                backup_name=backup_name,
            )

    assert target.read_bytes() == decoy
    assert (root / backup_name).read_bytes() == old
    assert (root / stage_name).read_bytes() == b"new report"


def test_hardlinked_target_is_rejected_before_any_namespace_change(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "source.txt"
    target.write_bytes(b"shared")
    alias = root / "alias.txt"
    try:
        os.link(target, alias)
    except OSError as exc:
        pytest.skip(f"Hard-link creation unavailable on this NTFS runner: {exc}")

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with pytest.raises(OSError, match="Hard-linked"):
            replace_with_backup_spike(parent, target.name, b"replacement")

    assert target.read_bytes() == b"shared"
    assert alias.read_bytes() == b"shared"
