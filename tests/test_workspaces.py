from pathlib import Path

import pytest

from devbridge.errors import DomainError, ErrorCode
from devbridge.filesystem import ReadOnlyWorkspaceFiles
from devbridge.workspaces import Workspace, WorkspaceRegistry


def make_registry(root: Path) -> WorkspaceRegistry:
    return WorkspaceRegistry((Workspace("project", str(root)),))


def test_registry_lists_only_enabled_workspaces(tmp_path: Path) -> None:
    registry = WorkspaceRegistry(
        (Workspace("project", str(tmp_path)), Workspace("disabled", str(tmp_path), False))
    )
    assert [item["name"] for item in registry.list_workspaces()] == ["project"]


@pytest.mark.parametrize("unsafe", ["../outside.txt", "/etc/passwd", r"C:\\Windows\\win.ini", r"\\\\server\\share"])
def test_rejects_absolute_and_traversal_paths(tmp_path: Path, unsafe: str) -> None:
    registry = make_registry(tmp_path)
    with pytest.raises(DomainError):
        registry.resolve("project", unsafe)


def test_rejects_unknown_workspace(tmp_path: Path) -> None:
    registry = make_registry(tmp_path)
    with pytest.raises(DomainError) as error:
        registry.resolve("missing", "file.txt")
    assert error.value.code is ErrorCode.NOT_FOUND


def test_rejects_symlink_component(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")
    link = root / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available in this environment")

    registry = make_registry(root)
    with pytest.raises(DomainError):
        registry.resolve("project", "escape/secret.txt")


def test_reads_utf8_text_file_within_workspace(tmp_path: Path) -> None:
    (tmp_path / "hello.txt").write_bytes(("سلام" + chr(10) + "DevBridge").encode("utf-8"))
    files = ReadOnlyWorkspaceFiles(make_registry(tmp_path))
    result = files.read_text_file("project", "hello.txt")
    assert result["content"] == "سلام\nDevBridge"
    assert result["size_bytes"] > 0


def test_rejects_binary_file_as_text(tmp_path: Path) -> None:
    (tmp_path / "binary.bin").write_bytes(bytes([0, 255]))
    files = ReadOnlyWorkspaceFiles(make_registry(tmp_path))
    with pytest.raises(DomainError) as error:
        files.read_text_file("project", "binary.bin")
    assert error.value.code is ErrorCode.INVALID_ARGUMENT


def test_lists_directory_without_following_links(tmp_path: Path) -> None:
    (tmp_path / "note.txt").write_text("ok", encoding="utf-8")
    files = ReadOnlyWorkspaceFiles(make_registry(tmp_path))
    result = files.list_directory("project")
    assert result["entries"] == [{"name": "note.txt", "type": "file", "size": 2}]


def test_rejects_file_over_size_limit(tmp_path: Path) -> None:
    from devbridge.filesystem import MAX_FILE_BYTES

    (tmp_path / "large.txt").write_bytes(b"a" * (MAX_FILE_BYTES + 1))
    files = ReadOnlyWorkspaceFiles(make_registry(tmp_path))
    with pytest.raises(DomainError) as error:
        files.read_text_file("project", "large.txt")
    assert error.value.code is ErrorCode.RESOURCE_LIMIT



def test_directory_truncation_is_reported_only_when_entries_are_omitted(tmp_path: Path) -> None:
    files = ReadOnlyWorkspaceFiles(make_registry(tmp_path))
    for index in range(200):
        (tmp_path / f"file-{index:03}.txt").write_text("x", encoding="utf-8")
    exact = files.list_directory("project")
    assert len(exact["entries"]) == 200
    assert exact["truncated"] is False

    (tmp_path / "file-200.txt").write_text("x", encoding="utf-8")
    overflow = files.list_directory("project")
    assert len(overflow["entries"]) == 200
    assert overflow["truncated"] is True


def test_rejects_windows_alternate_data_stream_and_ambiguous_names(tmp_path: Path) -> None:
    registry = make_registry(tmp_path)
    for unsafe in ("notes.txt:secret", "trailing.", "trailing "):
        with pytest.raises(DomainError):
            registry.resolve("project", unsafe)
