"""Windows handle-relative Git metadata snapshot spike.

The snapshot is deliberately not registered as an MCP tool. It copies only
HEAD, packed refs, local refs, and Git objects into a private temporary tree.
Dulwich reads only that snapshot, never the live Workspace.
"""

from __future__ import annotations

import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from devbridge.git_inspection_spike import GitInspectionSpikeError, GitRepositoryMetadata, inspect_git_metadata_spike
from devbridge.windows_native_directory import list_directory_from_chain
from devbridge.windows_native_fs_leaf import (
    MAX_FILE_READ_HARD_LIMIT,
    MAX_READ_CHUNK_SIZE,
    WindowsOpenedFile,
)
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_private_state import WindowsPrivateStateDirectory

MAX_GIT_SNAPSHOT_ENTRIES = 100_000
MAX_GIT_SNAPSHOT_FILE_BYTES = MAX_FILE_READ_HARD_LIMIT
MAX_GIT_SNAPSHOT_TOTAL_BYTES = 512 * 1024 * 1024
SNAPSHOT_DIRECTORY_PREFIX = "git-snapshot-"


class WindowsGitSnapshotError(ValueError):
    """Raised when a safe, bounded Git metadata snapshot cannot be created."""


class _SnapshotCounters:
    __slots__ = ("entries", "total_bytes")

    def __init__(self) -> None:
        self.entries = 0
        self.total_bytes = 0


def _identity_token(identity) -> str:
    return f"{identity.volume_serial:016x}:{identity.file_id.hex()}"


def _entry_signature(entry: dict[str, str | int]) -> tuple[str, str, int, int]:
    return (
        str(entry["type"]),
        str(entry["identity"]),
        int(entry["link_count"]),
        int(entry.get("size", 0)),
    )


def _list_entries(
    chain: WindowsDirectoryChain,
    counters: _SnapshotCounters | None = None,
) -> dict[str, dict[str, str | int]]:
    listing = list_directory_from_chain(chain, max_entries=MAX_GIT_SNAPSHOT_ENTRIES)
    if listing.truncated:
        raise WindowsGitSnapshotError("A Git metadata directory exceeds the entry limit.")

    result: dict[str, dict[str, str | int]] = {}
    for entry in listing.entries:
        name = entry.get("name")
        kind = entry.get("type")
        identity = entry.get("identity")
        link_count = entry.get("link_count")
        if (
            not isinstance(name, str)
            or not name
            or name in result
            or kind not in {"file", "directory"}
            or not isinstance(identity, str)
            or len(identity) != 49
            or not isinstance(link_count, int)
            or isinstance(link_count, bool)
        ):
            raise WindowsGitSnapshotError("Git metadata contains an unsupported directory entry.")
        if kind == "file":
            size = entry.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise WindowsGitSnapshotError("Git metadata file size is invalid.")
            if link_count != 1:
                raise WindowsGitSnapshotError("Hard-linked Git metadata files are not supported.")
        result[name] = entry
        if counters is not None:
            counters.entries += 1
            if counters.entries > MAX_GIT_SNAPSHOT_ENTRIES:
                raise WindowsGitSnapshotError("Git metadata exceeds the total entry limit.")
    return result


def _copy_file(
    chain: WindowsDirectoryChain,
    name: str,
    entry: dict[str, str | int],
    destination: Path,
    counters: _SnapshotCounters,
    source_handles: list[WindowsOpenedFile],
) -> None:
    size = int(entry["size"])
    if size > MAX_GIT_SNAPSHOT_FILE_BYTES:
        raise WindowsGitSnapshotError("A Git metadata file exceeds the per-file size limit.")
    if counters.total_bytes + size > MAX_GIT_SNAPSHOT_TOTAL_BYTES:
        raise WindowsGitSnapshotError("Git metadata exceeds the total snapshot size limit.")

    try:
        opened = WindowsOpenedFile.open_relative(
            chain,
            name,
            max_file_size=MAX_GIT_SNAPSHOT_FILE_BYTES,
        )
    except OSError as exc:
        raise WindowsGitSnapshotError("A Git metadata file could not be opened safely.") from exc

    source_handles.append(opened)
    info = opened.info
    if (
        _identity_token(info.identity) != entry["identity"]
        or info.size != size
        or info.link_count != 1
    ):
        raise WindowsGitSnapshotError("A Git metadata file changed identity before it was opened.")

    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        with destination.open("xb") as output:
            offset = 0
            while offset < size:
                chunk_size = min(MAX_READ_CHUNK_SIZE, size - offset)
                chunk = opened.read_at(offset, chunk_size)
                if not chunk:
                    raise WindowsGitSnapshotError("A Git metadata file ended before its recorded size.")
                output.write(chunk)
                offset += len(chunk)
        opened.verify_unchanged()
    except OSError as exc:
        raise WindowsGitSnapshotError("A Git metadata file could not be copied safely.") from exc

    counters.total_bytes += size


def _copy_tree(
    chain: WindowsDirectoryChain,
    destination: Path,
    relative_prefix: str,
    counters: _SnapshotCounters,
    source_handles: list[WindowsOpenedFile],
    *,
    skip_directories: frozenset[str] = frozenset(),
) -> dict[str, tuple[str, str, int, int]]:
    entries = _list_entries(chain, counters)
    signature: dict[str, tuple[str, str, int, int]] = {}

    for name in sorted(entries, key=str.casefold):
        entry = entries[name]
        relative = f"{relative_prefix}/{name}" if relative_prefix else name
        signature[relative] = _entry_signature(entry)

        if entry["type"] == "directory":
            if name in skip_directories:
                continue
            target_directory = destination / name
            target_directory.mkdir()
            chain.descend(name)
            try:
                if _identity_token(chain.identity) != entry["identity"]:
                    raise WindowsGitSnapshotError("A Git metadata directory changed identity before traversal.")
                signature.update(
                    _copy_tree(
                        chain,
                        target_directory,
                        relative,
                        counters,
                        source_handles,
                    )
                )
            finally:
                chain.ascend()
        else:
            _copy_file(
                chain,
                name,
                entry,
                destination / name,
                counters,
                source_handles,
            )
    return signature


def _scan_tree(
    chain: WindowsDirectoryChain,
    relative_prefix: str,
    *,
    skip_directories: frozenset[str] = frozenset(),
) -> dict[str, tuple[str, str, int, int]]:
    entries = _list_entries(chain)
    signature: dict[str, tuple[str, str, int, int]] = {}

    for name in sorted(entries, key=str.casefold):
        entry = entries[name]
        relative = f"{relative_prefix}/{name}" if relative_prefix else name
        signature[relative] = _entry_signature(entry)
        if entry["type"] == "directory":
            if name in skip_directories:
                continue
            chain.descend(name)
            try:
                if _identity_token(chain.identity) != entry["identity"]:
                    raise WindowsGitSnapshotError("A Git metadata directory changed identity during verification.")
                signature.update(
                    _scan_tree(
                        chain,
                        relative,
                        skip_directories=skip_directories,
                    )
                )
            finally:
                chain.ascend()
    return signature


def _check_marker_directory(
    chain: WindowsDirectoryChain,
    parent_entries: dict[str, dict[str, str | int]],
    directory_name: str,
    forbidden_name: str,
) -> None:
    entry = parent_entries.get(directory_name)
    if entry is None:
        return
    if entry["type"] != "directory":
        raise WindowsGitSnapshotError(f"Git metadata directory '{directory_name}' is invalid.")
    chain.descend(directory_name)
    try:
        if _identity_token(chain.identity) != entry["identity"]:
            raise WindowsGitSnapshotError(f"Git metadata directory '{directory_name}' changed identity.")
        entries = _list_entries(chain)
        if forbidden_name in entries:
            raise WindowsGitSnapshotError(
                f"Git metadata reference '{directory_name}/{forbidden_name}' is not supported."
            )
    finally:
        chain.ascend()


def _lock_snapshot_tree(
    chain: WindowsDirectoryChain,
    relative_prefix: str,
    locked_handles: list[WindowsOpenedFile],
) -> dict[str, tuple[str, str, int, int]]:
    entries = _list_entries(chain)
    signature: dict[str, tuple[str, str, int, int]] = {}
    for name in sorted(entries, key=str.casefold):
        entry = entries[name]
        relative = f"{relative_prefix}/{name}" if relative_prefix else name
        signature[relative] = _entry_signature(entry)
        if entry["type"] == "directory":
            chain.descend(name)
            try:
                if _identity_token(chain.identity) != entry["identity"]:
                    raise WindowsGitSnapshotError("A private snapshot directory changed identity.")
                signature.update(_lock_snapshot_tree(chain, relative, locked_handles))
            finally:
                chain.ascend()
        else:
            opened = WindowsOpenedFile.open_relative(
                chain,
                name,
                max_file_size=MAX_GIT_SNAPSHOT_FILE_BYTES,
            )
            if (
                _identity_token(opened.info.identity) != entry["identity"]
                or opened.info.size != entry["size"]
                or opened.info.link_count != 1
            ):
                opened.close()
                raise WindowsGitSnapshotError("A private snapshot file changed identity.")
            locked_handles.append(opened)
    return signature


@contextmanager
def create_windows_git_metadata_snapshot(
    workspace_root: str | os.PathLike[str],
    private_state: WindowsPrivateStateDirectory,
) -> Iterator[Path]:
    """Yield a private, handle-copied .git snapshot; Windows NTFS only."""
    if sys.platform != "win32":
        raise OSError("Handle-relative Git metadata snapshots are supported only on Windows NTFS.")
    if private_state.closed:
        raise WindowsGitSnapshotError("Private state directory is closed.")

    source_handles: list[WindowsOpenedFile] = []
    source_chain: WindowsDirectoryChain | None = None
    try:
        with tempfile.TemporaryDirectory(
            prefix=SNAPSHOT_DIRECTORY_PREFIX,
            dir=private_state.path,
        ) as temporary_root:
            snapshot_root = Path(temporary_root)
            snapshot_git = snapshot_root / ".git"
            snapshot_git.mkdir()

            source_chain = WindowsDirectoryChain.open_workspace_root(
                workspace_root,
                list_access=True,
                deny_delete_share=True,
            )
            source_chain.descend(".git")
            counters = _SnapshotCounters()
            root_before = _list_entries(source_chain, counters)
            for marker in ("commondir", "shallow"):
                if marker in root_before:
                    raise WindowsGitSnapshotError(f"Git metadata marker '{marker}' is not supported.")

            for entry in root_before.values():
                if entry["type"] not in {"file", "directory"}:
                    raise WindowsGitSnapshotError("The .git directory contains an unsupported entry.")

            head_entry = root_before.get("HEAD")
            refs_entry = root_before.get("refs")
            objects_entry = root_before.get("objects")
            packed_refs_entry = root_before.get("packed-refs")
            if head_entry is None or head_entry["type"] != "file":
                raise WindowsGitSnapshotError("A regular .git/HEAD file is required.")
            if refs_entry is None or refs_entry["type"] != "directory":
                raise WindowsGitSnapshotError("A .git/refs directory is required.")
            if objects_entry is None or objects_entry["type"] != "directory":
                raise WindowsGitSnapshotError("A .git/objects directory is required.")
            if packed_refs_entry is not None and packed_refs_entry["type"] != "file":
                raise WindowsGitSnapshotError(".git/packed-refs must be a regular file.")

            _check_marker_directory(source_chain, root_before, "info", "grafts")
            source_chain.descend("objects")
            try:
                if _identity_token(source_chain.identity) != objects_entry["identity"]:
                    raise WindowsGitSnapshotError(".git/objects changed identity.")
                objects_root = _list_entries(source_chain)
                _check_marker_directory(source_chain, objects_root, "info", "alternates")
            finally:
                source_chain.ascend()

            root_signature_before = {
                name: _entry_signature(entry) for name, entry in root_before.items()
            }

            _copy_file(
                source_chain,
                "HEAD",
                head_entry,
                snapshot_git / "HEAD",
                counters,
                source_handles,
            )
            if packed_refs_entry is not None:
                _copy_file(
                    source_chain,
                    "packed-refs",
                    packed_refs_entry,
                    snapshot_git / "packed-refs",
                    counters,
                    source_handles,
                )

            (snapshot_git / "refs").mkdir()
            source_chain.descend("refs")
            try:
                if _identity_token(source_chain.identity) != refs_entry["identity"]:
                    raise WindowsGitSnapshotError(".git/refs changed identity.")
                refs_signature = _copy_tree(
                    source_chain,
                    snapshot_git / "refs",
                    "refs",
                    counters,
                    source_handles,
                )
            finally:
                source_chain.ascend()

            (snapshot_git / "objects").mkdir()
            source_chain.descend("objects")
            try:
                if _identity_token(source_chain.identity) != objects_entry["identity"]:
                    raise WindowsGitSnapshotError(".git/objects changed identity.")
                objects_signature = _copy_tree(
                    source_chain,
                    snapshot_git / "objects",
                    "objects",
                    counters,
                    source_handles,
                    skip_directories=frozenset({"info"}),
                )
            finally:
                source_chain.ascend()

            root_after = _list_entries(source_chain)
            root_signature_after = {
                name: _entry_signature(entry) for name, entry in root_after.items()
            }
            if root_signature_after != root_signature_before:
                raise WindowsGitSnapshotError(".git directory entries changed during snapshot creation.")

            source_chain.descend("refs")
            try:
                refs_after = _scan_tree(source_chain, "refs")
            finally:
                source_chain.ascend()
            if refs_after != refs_signature:
                raise WindowsGitSnapshotError(".git/refs changed during snapshot creation.")

            source_chain.descend("objects")
            try:
                objects_after = _scan_tree(
                    source_chain,
                    "objects",
                    skip_directories=frozenset({"info"}),
                )
            finally:
                source_chain.ascend()
            if objects_after != objects_signature:
                raise WindowsGitSnapshotError(".git/objects changed during snapshot creation.")

            _check_marker_directory(source_chain, root_after, "info", "grafts")
            source_chain.descend("objects")
            try:
                objects_after_root = _list_entries(source_chain)
                _check_marker_directory(source_chain, objects_after_root, "info", "alternates")
            finally:
                source_chain.ascend()

            yield snapshot_root
    except WindowsGitSnapshotError:
        raise
    except OSError as exc:
        raise WindowsGitSnapshotError("A handle-relative Git metadata snapshot could not be created.") from exc
    finally:
        for opened in reversed(source_handles):
            try:
                opened.close()
            except OSError:
                pass
        if source_chain is not None:
            try:
                source_chain.close()
            except OSError:
                pass


def inspect_git_metadata_via_windows_snapshot(
    workspace_root: str | os.PathLike[str],
    private_state: WindowsPrivateStateDirectory,
    *,
    max_commits: int = 20,
) -> GitRepositoryMetadata:
    """Inspect HEAD/branches/recent commits through a locked private Git snapshot."""
    if sys.platform != "win32":
        raise OSError("Handle-relative Git metadata snapshots are supported only on Windows NTFS.")

    with create_windows_git_metadata_snapshot(workspace_root, private_state) as snapshot_root:
        snapshot_chain: WindowsDirectoryChain | None = None
        locked_handles: list[WindowsOpenedFile] = []
        try:
            snapshot_chain = WindowsDirectoryChain.open_workspace_root(
                snapshot_root,
                list_access=True,
                deny_delete_share=True,
            )
            snapshot_chain.descend(".git")
            snapshot_signature = _lock_snapshot_tree(snapshot_chain, "", locked_handles)
            result = inspect_git_metadata_spike(snapshot_root, max_commits=max_commits)
            final_signature = _scan_tree(snapshot_chain, "")
            if final_signature != snapshot_signature:
                raise WindowsGitSnapshotError("The private Git snapshot changed during inspection.")
            return result
        finally:
            for opened in reversed(locked_handles):
                try:
                    opened.close()
                except OSError:
                    pass
            if snapshot_chain is not None:
                try:
                    snapshot_chain.close()
                except OSError:
                    pass
