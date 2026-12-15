from __future__ import annotations

import hashlib
import os
import sys

import pytest

from devbridge.windows_native_fs_create import (
    MAX_CREATE_BYTES,
    WindowsCreateOnlyAdapter,
    WindowsRecoveryFile,
    WindowsStagedFile,
    _parse_workspace_relative_path,
)
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain


@pytest.mark.parametrize(
    ("path", "parents", "leaf"),
    [
        ("new.txt", (), "new.txt"),
        ("docs/new.txt", ("docs",), "new.txt"),
        ("docs/api/schema.json", ("docs", "api"), "schema.json"),
        ("نمونه/فایل.txt", ("نمونه",), "فایل.txt"),
    ],
)
def test_parses_canonical_workspace_relative_paths(path, parents, leaf):
    assert _parse_workspace_relative_path(path) == (parents, leaf)


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/absolute.txt",
        "../escape.txt",
        "folder/../escape.txt",
        "folder//file.txt",
        "folder\\file.txt",
        "folder/file.txt:stream",
        "folder/trailing.",
        "folder/trailing ",
        "folder/CON.txt",
    ],
)
def test_rejects_noncanonical_or_unsafe_paths(path):
    with pytest.raises(ValueError):
        _parse_workspace_relative_path(path)


@pytest.mark.parametrize("content", [b"x" * (MAX_CREATE_BYTES + 1), b"\xff", b"text\x00binary"])
def test_rejects_oversized_or_non_text_content_before_native_calls(content):
    adapter = WindowsCreateOnlyAdapter()
    with pytest.raises((ValueError, OSError)):
        adapter.create(
            "C:\\workspace",
            "new.txt",
            content,
            expected_parent_handle_identities=(),
        )


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only integration test.")
def test_creates_new_file_and_returns_verified_identity(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    content = "hello سلام".encode("utf-8")
    with WindowsDirectoryChain.open_workspace_root(root) as chain:
        expected = chain.identity_chain

    result = WindowsCreateOnlyAdapter().create(
        root,
        "new.txt",
        content,
        expected_parent_handle_identities=expected,
    )

    assert (root / "new.txt").read_bytes() == content
    assert result.size_bytes == len(content)
    assert len(result.identity.file_id) == 16
    assert result.sha256


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only integration test.")
def test_creates_nested_file_relative_to_held_parent_handles(tmp_path):
    root = tmp_path / "workspace"
    (root / "docs" / "api").mkdir(parents=True)
    content = b'{"ok":true}'
    with WindowsDirectoryChain.open_workspace_root(root) as chain:
        chain.descend("docs")
        chain.descend("api")
        expected = chain.identity_chain

    WindowsCreateOnlyAdapter().create(
        root,
        "docs/api/result.json",
        content,
        expected_parent_handle_identities=expected,
    )
    assert (root / "docs" / "api" / "result.json").read_bytes() == content


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only integration test.")
def test_existing_target_is_never_overwritten(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "existing.txt"
    target.write_bytes(b"original")
    with WindowsDirectoryChain.open_workspace_root(root) as chain:
        expected = chain.identity_chain

    with pytest.raises(OSError):
        WindowsCreateOnlyAdapter().create(
            root,
            "existing.txt",
            b"replacement",
            expected_parent_handle_identities=expected,
        )
    assert target.read_bytes() == b"original"
    assert not list(root.glob(".__devbridge_stage__*"))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only integration test.")
def test_parent_identity_mismatch_fails_before_staging(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    with pytest.raises(OSError, match="identity chain changed"):
        WindowsCreateOnlyAdapter().create(
            root,
            "new.txt",
            b"content",
            expected_parent_handle_identities=("not-the-real-parent",),
        )
    assert not (root / "new.txt").exists()
    assert not list(root.glob(".__devbridge_stage__*"))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only integration test.")
def test_flush_failure_cleans_only_the_staging_handle(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    with WindowsDirectoryChain.open_workspace_root(root) as chain:
        expected = chain.identity_chain

    def fail_flush(self):
        raise OSError("injected flush failure")

    monkeypatch.setattr(WindowsStagedFile, "flush", fail_flush)
    with pytest.raises(OSError, match="injected flush failure"):
        WindowsCreateOnlyAdapter().create(
            root,
            "new.txt",
            b"content",
            expected_parent_handle_identities=expected,
        )

    assert not (root / "new.txt").exists()
    assert not list(root.glob(".__devbridge_stage__*"))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only integration test.")
def test_write_failure_cleans_only_the_staging_handle(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    with WindowsDirectoryChain.open_workspace_root(root) as chain:
        expected = chain.identity_chain

    def fail_write(self, data):
        raise OSError("injected write failure")

    monkeypatch.setattr(WindowsStagedFile, "write_all", fail_write)
    with pytest.raises(OSError, match="injected write failure"):
        WindowsCreateOnlyAdapter().create(
            root,
            "new.txt",
            b"content",
            expected_parent_handle_identities=expected,
        )

    assert not (root / "new.txt").exists()
    assert not list(root.glob(".__devbridge_stage__*"))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only race regression test.")
def test_target_created_after_preview_is_not_replaced(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "new.txt"
    with WindowsDirectoryChain.open_workspace_root(root) as chain:
        expected = chain.identity_chain

    original_publish = WindowsStagedFile.publish_no_replace

    def race_create_target(self, parent, target_name):
        target.write_bytes(b"racer-owned")
        return original_publish(self, parent, target_name)

    monkeypatch.setattr(WindowsStagedFile, "publish_no_replace", race_create_target)
    with pytest.raises(OSError):
        WindowsCreateOnlyAdapter().create(
            root,
            "new.txt",
            b"approved-content",
            expected_parent_handle_identities=expected,
        )

    assert target.read_bytes() == b"racer-owned"
    assert not list(root.glob(".__devbridge_stage__*"))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only race regression test.")
def test_parent_directory_cannot_be_renamed_while_mutation_anchor_is_held(tmp_path):
    root = tmp_path / "workspace"
    parent = root / "parent"
    moved = root / "parent-moved"
    parent.mkdir(parents=True)

    with WindowsDirectoryChain.open_workspace_root(
        root,
        deny_delete_share=True,
    ) as chain:
        chain.descend("parent")
        with pytest.raises(OSError):
            os.rename(parent, moved)
        assert parent.is_dir()
        assert not moved.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native create-only race regression test.")
def test_path_substitution_during_commit_is_blocked_by_held_parent_chain(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    parent = root / "parent"
    moved = root / "moved-parent"
    parent.mkdir(parents=True)
    with WindowsDirectoryChain.open_workspace_root(root) as chain:
        chain.descend("parent")
        expected = chain.identity_chain

    original_create = WindowsStagedFile.create_relative

    def attempt_parent_swap(chain, stage_name):
        with pytest.raises(OSError):
            os.rename(parent, moved)
        return original_create(chain, stage_name)

    monkeypatch.setattr(WindowsStagedFile, "create_relative", attempt_parent_swap)
    WindowsCreateOnlyAdapter().create(
        root,
        "parent/new.txt",
        b"safe",
        expected_parent_handle_identities=expected,
    )

    assert (parent / "new.txt").read_bytes() == b"safe"
    assert not moved.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native recovery HANDLE integration test.")
def test_recovery_file_hashes_same_handle_and_deletes_exact_stage(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    stage_name = ".__devbridge_stage__" + "a" * 32
    content = "recovery محتوى".encode("utf-8")

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with WindowsStagedFile.create_relative(parent, stage_name) as staged:
            staged.write_all(content)
            staged.flush()
            expected_identity, expected_size, links = staged.inspect()
            assert expected_size == len(content)
            assert links == 1

        with WindowsRecoveryFile.open_relative(
            parent, stage_name, delete_access=True
        ) as recovered:
            assert recovered is not None
            identity, size, digest = recovered.read_digest()
            assert identity == expected_identity
            assert size == len(content)
            assert digest == hashlib.sha256(content).hexdigest()
            recovered.mark_delete(expected_identity)

    assert not (root / stage_name).exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native recovery HANDLE integration test.")
def test_recovery_open_returns_none_only_for_confirmed_missing_name(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    with WindowsDirectoryChain.open_workspace_root(root) as parent:
        assert WindowsRecoveryFile.open_relative(parent, "missing.txt") is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native recovery HANDLE integration test.")
def test_recovery_read_only_handle_cannot_mark_target_for_deletion(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "user-file.txt"
    target.write_bytes(b"user data")

    with WindowsDirectoryChain.open_workspace_root(root) as parent:
        with WindowsRecoveryFile.open_relative(
            parent, target.name, delete_access=False
        ) as opened:
            assert opened is not None
            identity, _, _ = opened.inspect()
            with pytest.raises(OSError, match="DELETE access"):
                opened.mark_delete(identity)

    assert target.read_bytes() == b"user data"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native recovery HANDLE integration test.")
def test_recovery_open_rejects_hardlinked_files(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "source.txt"
    source.write_bytes(b"shared data")
    alias = root / "alias.txt"
    os.link(source, alias)

    with WindowsDirectoryChain.open_workspace_root(root) as parent:
        with pytest.raises(OSError, match="hard-link"):
            WindowsRecoveryFile.open_relative(parent, source.name)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native recovery HANDLE race regression test.")
def test_recovery_open_uses_held_parent_handle_after_textual_path_substitution(tmp_path):
    root = tmp_path / "workspace"
    parent_path = root / "parent"
    moved_path = root / "moved-parent"
    parent_path.mkdir(parents=True)
    stage_name = ".__devbridge_stage__" + "b" * 32
    original = b"original-stage"
    decoy = b"decoy-stage"

    with WindowsDirectoryChain.open_workspace_root(root) as parent:
        parent.descend("parent")
        with WindowsStagedFile.create_relative(parent, stage_name) as staged:
            staged.write_all(original)
            staged.flush()
            original_identity, _, _ = staged.inspect()

        os.rename(parent_path, moved_path)
        parent_path.mkdir()
        (parent_path / stage_name).write_bytes(decoy)

        with WindowsRecoveryFile.open_relative(
            parent, stage_name, delete_access=True
        ) as recovered:
            assert recovered is not None
            identity, size, digest = recovered.read_digest()
            assert identity == original_identity
            assert size == len(original)
            assert digest == hashlib.sha256(original).hexdigest()
            recovered.mark_delete(original_identity)

    assert not (moved_path / stage_name).exists()
    assert (parent_path / stage_name).read_bytes() == decoy


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native recovery hard-link race regression test.")
def test_recovery_cleanup_rechecks_hardlink_topology_after_open(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "stage.bin"
    source.write_bytes(b"stage bytes")
    alias = root / "alias.bin"

    with WindowsDirectoryChain.open_workspace_root(root) as parent:
        with WindowsRecoveryFile.open_relative(
            parent, source.name, delete_access=True
        ) as opened:
            assert opened is not None
            identity, _, _ = opened.inspect()
            try:
                os.link(source, alias)
            except OSError:
                # The held HANDLE may prevent the hard-link operation entirely.
                pass
            if alias.exists():
                with pytest.raises(OSError, match="hard-link"):
                    opened.mark_delete(identity)
            else:
                opened.mark_delete(identity)

    if alias.exists():
        assert source.read_bytes() == b"stage bytes"
        assert alias.read_bytes() == b"stage bytes"
    else:
        assert not source.exists()
