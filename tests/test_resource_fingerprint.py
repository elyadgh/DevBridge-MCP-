from __future__ import annotations

import os

import pytest

from devbridge.errors import DomainError
from devbridge.resource_fingerprint import ResourceFingerprintService
from devbridge.workspaces import Workspace, WorkspaceRegistry


def service_for(root):
    registry = WorkspaceRegistry((Workspace("project", root),))
    return ResourceFingerprintService(registry)


def test_missing_target_has_stable_absence_fingerprint(tmp_path):
    (tmp_path / "src").mkdir()
    service = service_for(tmp_path)

    first = service.inspect_file("project", "src/new.py", policy_version="policy-1", allow_missing=True)
    second = service.inspect_file("project", "src/new.py", policy_version="policy-1", allow_missing=True)

    assert not first.exists
    assert first.fingerprint == second.fingerprint
    assert first.content is None


def test_target_creation_invalidates_absence_fingerprint(tmp_path):
    (tmp_path / "src").mkdir()
    service = service_for(tmp_path)
    before = service.inspect_file("project", "src/new.py", policy_version="p", allow_missing=True)
    (tmp_path / "src/new.py").write_text("hello", encoding="utf-8")
    after = service.inspect_file("project", "src/new.py", policy_version="p", allow_missing=True)

    assert before.fingerprint != after.fingerprint
    assert after.exists
    assert after.content == "hello"


def test_content_and_policy_changes_invalidate_fingerprint(tmp_path):
    target = tmp_path / "example.txt"
    target.write_text("one", encoding="utf-8")
    service = service_for(tmp_path)
    first = service.inspect_file("project", "example.txt", policy_version="p1")
    target.write_text("two", encoding="utf-8")
    second = service.inspect_file("project", "example.txt", policy_version="p1")
    third = service.inspect_file("project", "example.txt", policy_version="p2")

    assert first.fingerprint != second.fingerprint
    assert second.fingerprint != third.fingerprint


@pytest.mark.parametrize("path", ["../escape.txt", "/absolute.txt", r"..\\escape.txt", "C:/drive.txt", "a//b.txt"])
def test_rejects_unsafe_relative_paths(tmp_path, path):
    service = service_for(tmp_path)
    with pytest.raises(DomainError):
        service.inspect_file("project", path, policy_version="p", allow_missing=True)


def test_rejects_symlink_target(tmp_path):
    outside = tmp_path.parent / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable.")
    service = service_for(tmp_path)

    with pytest.raises(DomainError):
        service.inspect_file("project", "link.txt", policy_version="p", allow_missing=True)


def test_rejects_hard_linked_target(tmp_path):
    original = tmp_path / "original.txt"
    original.write_text("content", encoding="utf-8")
    linked = tmp_path / "linked.txt"
    try:
        os.link(original, linked)
    except OSError:
        pytest.skip("Hard-link creation is unavailable.")
    service = service_for(tmp_path)

    with pytest.raises(DomainError, match="hard links"):
        service.inspect_file("project", "linked.txt", policy_version="p")


def test_missing_parent_is_not_created(tmp_path):
    service = service_for(tmp_path)
    with pytest.raises(DomainError):
        service.inspect_file("project", "missing/new.txt", policy_version="p", allow_missing=True)
    assert not (tmp_path / "missing").exists()



@pytest.mark.skipif(os.name != "nt", reason="Windows native parent HANDLE identity test")
def test_windows_snapshot_binds_the_held_parent_identity_chain(tmp_path):
    (tmp_path / "src").mkdir()
    service = service_for(tmp_path)

    first = service.inspect_file(
        "project", "src/new.py", policy_version="p", allow_missing=True
    )
    second = service.inspect_file(
        "project", "src/new.py", policy_version="p", allow_missing=True
    )

    assert len(first.parent_handle_identities) >= 3  # volume root, workspace root, src
    assert first.parent_handle_identities == second.parent_handle_identities
    assert first.fingerprint == second.fingerprint


@pytest.mark.skipif(os.name != "nt", reason="Windows native parent HANDLE identity test")
def test_windows_parent_replacement_changes_the_approval_fingerprint(tmp_path):
    parent = tmp_path / "src"
    parent.mkdir()
    service = service_for(tmp_path)

    before = service.inspect_file(
        "project", "src/new.py", policy_version="p", allow_missing=True
    )
    parent.rename(tmp_path / "src-held")
    parent.mkdir()
    after = service.inspect_file(
        "project", "src/new.py", policy_version="p", allow_missing=True
    )

    assert before.parent_handle_identities != after.parent_handle_identities
    assert before.fingerprint != after.fingerprint


@pytest.mark.skipif(os.name != "nt", reason="Windows native target HANDLE identity test")
def test_windows_existing_target_snapshot_binds_exact_handle_identity(tmp_path):
    target = tmp_path / "settings.txt"
    target.write_text("configuration", encoding="utf-8")
    service = service_for(tmp_path)

    first = service.inspect_file("project", "settings.txt", policy_version="p")
    second = service.inspect_file("project", "settings.txt", policy_version="p")

    assert first.target_handle_identity
    assert first.target_handle_identity == second.target_handle_identity
    assert first.fingerprint == second.fingerprint


@pytest.mark.skipif(os.name != "nt", reason="Windows native target HANDLE identity test")
def test_windows_replacing_target_object_with_identical_bytes_changes_fingerprint(tmp_path):
    target = tmp_path / "settings.txt"
    target.write_text("same bytes", encoding="utf-8")
    service = service_for(tmp_path)
    before = service.inspect_file("project", "settings.txt", policy_version="p")

    replacement = tmp_path / "replacement.tmp"
    replacement.write_text("same bytes", encoding="utf-8")
    target.unlink()
    replacement.rename(target)

    after = service.inspect_file("project", "settings.txt", policy_version="p")
    assert before.target_handle_identity != after.target_handle_identity
    assert before.fingerprint != after.fingerprint
