from __future__ import annotations

import pytest

from devbridge.errors import DomainError
from devbridge.file_preview import FilePreviewService, MAX_APPROVAL_CONTENT_BYTES
from devbridge.resource_fingerprint import ResourceFingerprintService
from devbridge.workspaces import Workspace, WorkspaceRegistry


def preview_for(root):
    registry = WorkspaceRegistry((Workspace("project", root),))
    fingerprints = ResourceFingerprintService(registry)
    return FilePreviewService(fingerprints)


def test_create_preview_binds_exact_content_and_absent_target(tmp_path):
    (tmp_path / "src").mkdir()
    prepared = preview_for(tmp_path).prepare_create(
        "project", "src/new.py", "print('ok')\n", policy_version="policy-v1"
    )

    assert prepared.operation == "file.create"
    assert prepared.approval_arguments()["path"] == "src/new.py"
    assert prepared.approval_arguments()["content"] == "print('ok')\n"
    assert prepared.approval_arguments()["expected_parent_handle_identities"] == list(
        prepared.parent_handle_identities
    )
    assert "print('ok')" in prepared.presentation_preview
    assert prepared.presentation_preview.startswith("--- /dev/null\n")
    assert prepared.resource_fingerprint


def test_create_preview_refuses_existing_target(tmp_path):
    (tmp_path / "already.txt").write_text("old", encoding="utf-8")
    with pytest.raises(DomainError):
        preview_for(tmp_path).prepare_create("project", "already.txt", "new", policy_version="p")


def test_replace_preview_contains_diff_and_old_content_hash(tmp_path):
    (tmp_path / "example.py").write_text("print('old')\n", encoding="utf-8")
    prepared = preview_for(tmp_path).prepare_replace(
        "project", "example.py", "print('new')\n", policy_version="p"
    )

    assert prepared.operation == "file.replace"
    assert prepared.approval_arguments()["expected_old_sha256"]
    assert "expected_original_handle_identity" in prepared.approval_arguments()
    assert prepared.approval_arguments()["expected_parent_handle_identities"] == list(
        prepared.parent_handle_identities
    )
    assert "-print('old')" in prepared.presentation_preview
    assert "+print('new')" in prepared.presentation_preview
    assert "Old SHA-256:" in prepared.presentation_impact


def test_prepared_arguments_are_returned_as_fresh_objects(tmp_path):
    (tmp_path / "new.txt").write_text("old", encoding="utf-8")
    prepared = preview_for(tmp_path).prepare_replace("project", "new.txt", "new", policy_version="p")
    first = prepared.approval_arguments()
    first["content"] = "tampered"
    assert prepared.approval_arguments()["content"] == "new"


@pytest.mark.parametrize("content", ["bad\x00text", "x" * (MAX_APPROVAL_CONTENT_BYTES + 1)])
def test_rejects_nul_or_oversized_proposed_content(tmp_path, content):
    with pytest.raises(DomainError):
        preview_for(tmp_path).prepare_create("project", "new.txt", content, policy_version="p")


def test_replace_requires_existing_target(tmp_path):
    with pytest.raises(DomainError):
        preview_for(tmp_path).prepare_replace("project", "missing.txt", "new", policy_version="p")
