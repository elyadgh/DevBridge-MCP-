import os
import struct
import sys
from pathlib import Path

import pytest

from devbridge import windows_native_directory
from devbridge.filesystem import ReadOnlyWorkspaceFiles
from devbridge.windows_native_directory import parse_file_names_information
from devbridge.workspaces import Workspace, WorkspaceRegistry


def _record(name: str, next_offset: int = 0) -> bytes:
    encoded = name.encode("utf-16-le")
    raw = struct.pack("<III", next_offset, 0, len(encoded)) + encoded
    if next_offset:
        assert next_offset >= len(raw)
        raw += b"\x00" * (next_offset - len(raw))
    return raw


def test_parse_file_names_information_single_and_multiple_records() -> None:
    first = _record("alpha.txt", 32)
    second = _record("notes")
    assert parse_file_names_information(first + second) == ["alpha.txt", "notes"]


def test_parse_file_names_information_skips_dot_entries() -> None:
    assert parse_file_names_information(_record(".", 16) + _record("..")) == []


@pytest.mark.parametrize(
    "payload",
    [
        b"\x00" * 11,
        struct.pack("<III", 0, 0, 3) + b"abc",
        struct.pack("<III", 4, 0, 2) + b"a\x00",
        struct.pack("<III", 0, 0, 8) + b"a\x00",
    ],
)
def test_parse_file_names_information_rejects_malformed_records(payload: bytes) -> None:
    with pytest.raises(OSError):
        parse_file_names_information(payload)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE integration test")
def test_windows_listing_uses_held_handles_and_classifies_entries(tmp_path: Path) -> None:
    (tmp_path / "note.txt").write_text("hello", encoding="utf-8")
    (tmp_path / "folder").mkdir()
    (tmp_path / "folder" / "nested.txt").write_text("inside", encoding="utf-8")
    try:
        (tmp_path / "linked-folder").symlink_to(tmp_path / "folder", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable on this Windows runner")

    registry = WorkspaceRegistry((Workspace("project", str(tmp_path)),))
    listing = ReadOnlyWorkspaceFiles(registry).list_directory("project")

    by_name = {entry["name"]: entry for entry in listing["entries"]}
    assert by_name["note.txt"] == {"name": "note.txt", "type": "file", "size": 5}
    assert by_name["folder"] == {"name": "folder", "type": "directory"}
    assert by_name["linked-folder"] == {"name": "linked-folder", "type": "blocked_link"}
    assert listing["truncated"] is False

    nested = ReadOnlyWorkspaceFiles(registry).list_directory("project", "folder")
    assert nested["entries"] == [
        {"name": "nested.txt", "type": "file", "size": 6}
    ]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE integration test")
def test_windows_listing_preserves_the_200_entry_limit(tmp_path: Path) -> None:
    for index in range(205):
        (tmp_path / f"item-{index:03}.txt").write_text("x", encoding="utf-8")
    registry = WorkspaceRegistry((Workspace("project", str(tmp_path)),))
    listing = ReadOnlyWorkspaceFiles(registry).list_directory("project")
    assert len(listing["entries"]) == 200
    assert listing["truncated"] is True



@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE race regression test")
def test_windows_listing_stays_anchored_after_parent_path_is_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    parent = workspace / "parent"
    moved_parent = workspace / "parent-held"
    workspace.mkdir()
    parent.mkdir()
    (parent / "inside.txt").write_text("original", encoding="utf-8")

    with windows_native_directory.WindowsDirectoryChain.open_workspace_root(
        workspace, list_access=True
    ) as chain:
        chain.descend("parent")
        original_query = windows_native_directory._query_names
        swapped = False

        def query_then_replace_path(handle: int, maximum: int):
            nonlocal swapped
            names, truncated = original_query(handle, maximum)
            if not swapped:
                # Replace the textual path after names are obtained but before
                # each child is opened/classified. The held parent HANDLE must
                # continue to identify the original directory object.
                os.rename(parent, moved_parent)
                parent.mkdir()
                (parent / "decoy.txt").write_text("not-authorized", encoding="utf-8")
                swapped = True
            return names, truncated

        monkeypatch.setattr(
            windows_native_directory, "_query_names", query_then_replace_path
        )

        first = windows_native_directory.list_directory_from_chain(
            chain, max_entries=200
        )
        assert swapped is True
        assert [
            {key: value for key, value in entry.items() if key in {"name", "type", "size"}}
            for entry in first.entries
        ] == [{"name": "inside.txt", "type": "file", "size": 8}]
        assert len(first.entries[0]["identity"]) == 49
        assert first.entries[0]["link_count"] == 1

        # Repeat enumeration while the configured path resolves to the decoy.
        for _ in range(25):
            listing = windows_native_directory.list_directory_from_chain(
                chain, max_entries=200
            )
            assert [
                {key: value for key, value in entry.items() if key in {"name", "type", "size"}}
                for entry in listing.entries
            ] == [{"name": "inside.txt", "type": "file", "size": 8}]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native HANDLE identity test")
def test_windows_directory_listing_identity_changes_when_file_is_replaced(tmp_path: Path) -> None:
    target = tmp_path / "tracked.txt"
    replacement = tmp_path / "replacement.txt"
    target.write_text("first", encoding="utf-8")
    replacement.write_text("second", encoding="utf-8")

    with windows_native_directory.WindowsDirectoryChain.open_workspace_root(
        tmp_path, list_access=True
    ) as chain:
        before = windows_native_directory.list_directory_from_chain(chain, max_entries=200)
        before_entry = next(entry for entry in before.entries if entry["name"] == "tracked.txt")
        os.replace(replacement, target)
        after = windows_native_directory.list_directory_from_chain(chain, max_entries=200)
        after_entry = next(entry for entry in after.entries if entry["name"] == "tracked.txt")

    assert before_entry["identity"] != after_entry["identity"]
    assert before_entry["link_count"] == after_entry["link_count"] == 1
