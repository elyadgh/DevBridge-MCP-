from __future__ import annotations

import pytest

from devbridge.authorization import WorkspacePolicy
from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import LocalIdentityProvider, RequestContext
from devbridge.text_file_service import (
    MAX_TEXT_FILE_BYTES,
    PortableWorkspaceByteReader,
    WorkspaceTextReadService,
)
from devbridge.workspaces import Workspace, WorkspaceRegistry


@pytest.fixture
def configured(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "hello.txt").write_text("Hello, world!", encoding="utf-8")
    registry = WorkspaceRegistry((Workspace("project", root),))
    identity = LocalIdentityProvider()
    policy = WorkspacePolicy.read_only(identity, ("project",))
    service = WorkspaceTextReadService(identity, policy, registry, PortableWorkspaceByteReader())
    return root, registry, identity, policy, service


def test_reads_utf8_text_and_returns_bounded_metadata(configured):
    _, _, identity, _, service = configured
    result = service.read_text_file(identity.context, "project", "hello.txt")
    assert result == {
        "workspace": "project",
        "path": "hello.txt",
        "size_bytes": 13,
        "content": "Hello, world!",
    }


def test_reads_multibyte_utf8_without_corrupting_characters(configured):
    root, _, identity, _, service = configured
    expected = "سلام، جهان! — 日本語"
    (root / "unicode.txt").write_text(expected, encoding="utf-8")
    result = service.read_text_file(identity.context, "project", "unicode.txt")
    assert result["content"] == expected
    assert result["size_bytes"] == len(expected.encode("utf-8"))


def test_rejects_invalid_utf8(configured):
    root, _, identity, _, service = configured
    (root / "invalid.txt").write_bytes(b"\xff\xfe")
    with pytest.raises(DomainError) as error:
        service.read_text_file(identity.context, "project", "invalid.txt")
    assert error.value.code == ErrorCode.INVALID_ARGUMENT


def test_rejects_nul_binary_content(configured):
    root, _, identity, _, service = configured
    (root / "binary.txt").write_bytes(b"hello\x00world")
    with pytest.raises(DomainError) as error:
        service.read_text_file(identity.context, "project", "binary.txt")
    assert error.value.code == ErrorCode.INVALID_ARGUMENT


def test_rejects_files_over_one_mib(configured):
    root, _, identity, _, service = configured
    (root / "large.txt").write_bytes(b"x" * (MAX_TEXT_FILE_BYTES + 1))
    with pytest.raises(DomainError) as error:
        service.read_text_file(identity.context, "project", "large.txt")
    assert error.value.code == ErrorCode.RESOURCE_LIMIT


@pytest.mark.parametrize("path", ["../outside.txt", "/etc/passwd", "folder\\secret.txt", "a//b.txt", "./x.txt"])
def test_rejects_unsafe_relative_paths(configured, path):
    _, _, identity, _, service = configured
    with pytest.raises(DomainError):
        service.read_text_file(identity.context, "project", path)


def test_rejects_symlink_target(configured, tmp_path):
    root, _, identity, _, service = configured
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    (root / "link.txt").symlink_to(outside)
    with pytest.raises(DomainError):
        service.read_text_file(identity.context, "project", "link.txt")


def test_authorization_denial_happens_before_workspace_lookup(configured):
    _, registry, identity, _, _ = configured
    denied_policy = WorkspacePolicy(identity, ())
    service = WorkspaceTextReadService(identity, denied_policy, registry, PortableWorkspaceByteReader())
    with pytest.raises(DomainError) as error:
        service.read_text_file(identity.context, "project", "hello.txt")
    assert error.value.code == ErrorCode.PERMISSION_DENIED


def test_rejects_forged_or_copied_context(configured):
    _, _, identity, _, service = configured
    forged = RequestContext(
        principal_id=identity.context.principal_id,
        session_id=identity.context.session_id,
        server_instance_id=identity.context.server_instance_id,
        transport=identity.context.transport,
        identity_assurance=identity.context.identity_assurance,
        created_at=identity.context.created_at,
    )
    with pytest.raises(DomainError) as error:
        service.read_text_file(forged, "project", "hello.txt")
    assert error.value.code == ErrorCode.PERMISSION_DENIED


def test_rejects_closed_identity_session(configured):
    _, _, identity, _, service = configured
    identity.close()
    with pytest.raises(DomainError) as error:
        service.read_text_file(identity.context, "project", "hello.txt")
    assert error.value.code == ErrorCode.PERMISSION_DENIED


def test_missing_file_is_reported_as_not_found(configured):
    _, _, identity, _, service = configured
    with pytest.raises(DomainError) as error:
        service.read_text_file(identity.context, "project", "missing.txt")
    assert error.value.code == ErrorCode.NOT_FOUND
