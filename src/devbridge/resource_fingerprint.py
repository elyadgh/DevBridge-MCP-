"""Read-only resource snapshots and fingerprints for approval previews.

Fingerprints detect observed changes between preview and later validation. They are
not a substitute for handle-relative, race-resistant filesystem operations at commit.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from devbridge.errors import DomainError, ErrorCode
from devbridge.filesystem import MAX_FILE_BYTES
from devbridge.workspaces import WorkspaceRegistry

_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


@dataclass(frozen=True, slots=True)
class ResourceSnapshot:
    """Immutable observation of one workspace-relative file and its parent chain."""

    workspace: str
    relative_path: str
    exists: bool
    content: str | None
    content_sha256: str | None
    size_bytes: int
    fingerprint: str
    parent_handle_identities: tuple[str, ...] = ()
    target_handle_identity: str | None = None


def _windows_parent_handle_identities(root: Path, parent_parts: tuple[str, ...]) -> tuple[str, ...]:
    """Capture the held volume-to-parent identity chain on supported Windows NTFS."""
    if sys.platform != "win32":
        return ()
    from devbridge.windows_native_fs_resolver import WindowsDirectoryChain

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as chain:
        for component in parent_parts:
            chain.descend(component)
        return chain.identity_chain


def _windows_target_snapshot(
    root: Path,
    parent_parts: tuple[str, ...],
    target_name: str,
) -> tuple[tuple[str, ...], str, bytes]:
    """Read the existing target and capture its exact native HANDLE identity."""
    from devbridge.windows_native_fs_replace_spike import WindowsReplaceTarget
    from devbridge.windows_native_fs_resolver import WindowsDirectoryChain

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as chain:
        for component in parent_parts:
            chain.descend(component)
        parent_identities = chain.identity_chain
        with WindowsReplaceTarget.open_relative(chain, target_name) as target:
            identity, size, links = target.inspect()
            if links != 1:
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Hard-linked targets are not supported.")
            content = target.read_bytes()
            if len(content) != size:
                raise DomainError(ErrorCode.RESOURCE_CONFLICT, "Target size changed during native inspection.")
            identity_token = f"{identity.volume_serial:016x}:{identity.file_id.hex()}"
            return parent_identities, identity_token, content


def _path_parts(relative_path: str) -> tuple[str, ...]:
    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid workspace-relative file path is required.")
    if "\\" in relative_path or relative_path.startswith("/"):
        raise DomainError(ErrorCode.PERMISSION_DENIED, "Absolute and alternate-separator paths are not allowed.")
    windows_path = PureWindowsPath(relative_path)
    posix_path = PurePosixPath(relative_path)
    if windows_path.is_absolute() or windows_path.drive or posix_path.is_absolute():
        raise DomainError(ErrorCode.PERMISSION_DENIED, "Absolute paths are not allowed.")
    parts = tuple(relative_path.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        raise DomainError(ErrorCode.PERMISSION_DENIED, "Path traversal and empty components are not allowed.")
    if any(any(ord(char) < 0x20 or ord(char) == 0x7F for char in part) for part in parts):
        raise DomainError(ErrorCode.INVALID_ARGUMENT, "Control characters are not allowed in path components.")
    if any(":" in part or part.endswith((".", " ")) for part in parts):
        raise DomainError(ErrorCode.PERMISSION_DENIED, "Alternate streams and ambiguous path names are not allowed.")
    return parts


def _is_reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & _REPARSE_FLAG)


def _stat_identity(info: os.stat_result) -> dict[str, int]:
    return {
        "device": int(info.st_dev),
        "inode": int(info.st_ino),
        "mode": int(info.st_mode),
        "links": int(info.st_nlink),
        "size": int(info.st_size),
        "mtime_ns": int(getattr(info, "st_mtime_ns", int(info.st_mtime * 1_000_000_000))),
        "ctime_ns": int(getattr(info, "st_ctime_ns", int(info.st_ctime * 1_000_000_000))),
    }


class ResourceFingerprintService:
    """Compute bounded fingerprints from server-observed filesystem state."""

    def __init__(self, registry: WorkspaceRegistry) -> None:
        self._registry = registry

    def inspect_file(
        self,
        workspace: str,
        relative_path: str,
        *,
        policy_version: str,
        allow_missing: bool = False,
    ) -> ResourceSnapshot:
        if not isinstance(policy_version, str) or not policy_version or len(policy_version) > 256:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid workspace policy version is required.")

        parts = _path_parts(relative_path)
        registered = self._registry.get(workspace)
        root = registered.root
        try:
            parent_handle_identities_before = _windows_parent_handle_identities(root, parts[:-1])
        except OSError as exc:
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "Workspace parent chain could not be resolved through supported native handles.",
            ) from exc
        try:
            root_info = root.lstat()
        except OSError as exc:
            raise DomainError(ErrorCode.OPERATION_FAILED, "Workspace root could not be inspected.") from exc
        if stat.S_ISLNK(root_info.st_mode) or _is_reparse(root_info) or not stat.S_ISDIR(root_info.st_mode):
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Workspace root is not a safe directory.")

        parent = root
        parent_chain: list[dict[str, object]] = [{"path": ".", "stat": _stat_identity(root_info)}]
        for component in parts[:-1]:
            parent = parent / component
            try:
                info = parent.lstat()
            except OSError as exc:
                raise DomainError(ErrorCode.NOT_FOUND, "A parent directory does not exist or is inaccessible.") from exc
            if stat.S_ISLNK(info.st_mode) or _is_reparse(info) or not stat.S_ISDIR(info.st_mode):
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Parent path contains an unsafe or non-directory object.")
            parent_chain.append({
                "path": "/".join(parts[: len(parent_chain)]),
                "stat": _stat_identity(info),
            })

        target = parent / parts[-1]
        target_info: os.stat_result | None
        try:
            target_info = target.lstat()
        except FileNotFoundError:
            target_info = None
        except OSError as exc:
            raise DomainError(ErrorCode.OPERATION_FAILED, "Target resource could not be inspected.") from exc

        content: str | None = None
        content_hash: str | None = None
        size_bytes = 0
        target_handle_identity: str | None = None
        target_state: dict[str, object]
        if target_info is None:
            if not allow_missing:
                raise DomainError(ErrorCode.NOT_FOUND, "Target file does not exist.")
            target_state = {"exists": False}
        else:
            if stat.S_ISLNK(target_info.st_mode) or _is_reparse(target_info):
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Symbolic links and reparse points are not allowed.")
            if not stat.S_ISREG(target_info.st_mode):
                raise DomainError(ErrorCode.INVALID_ARGUMENT, "Target must be a regular text file.")
            if target_info.st_nlink > 1:
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Files with multiple hard links are not supported.")
            if target_info.st_size > MAX_FILE_BYTES:
                raise DomainError(ErrorCode.RESOURCE_LIMIT, "Target file exceeds the 1 MiB inspection limit.")

            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(target, flags)
            except OSError as exc:
                raise DomainError(ErrorCode.OPERATION_FAILED, "Target file could not be opened safely.") from exc
            try:
                opened = os.fstat(descriptor)
                current = target.lstat()
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or stat.S_ISLNK(current.st_mode)
                    or _is_reparse(current)
                    or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
                    or opened.st_nlink > 1
                ):
                    raise DomainError(ErrorCode.RESOURCE_CONFLICT, "Target identity changed during inspection.")
                if opened.st_size > MAX_FILE_BYTES:
                    raise DomainError(ErrorCode.RESOURCE_LIMIT, "Target file exceeds the 1 MiB inspection limit.")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(descriptor, min(65536, MAX_FILE_BYTES + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > MAX_FILE_BYTES:
                        raise DomainError(ErrorCode.RESOURCE_LIMIT, "Target file exceeds the 1 MiB inspection limit.")
                raw = b"".join(chunks)
                after = os.fstat(descriptor)
                final_path_info = target.lstat()
                if (
                    (opened.st_dev, opened.st_ino) != (after.st_dev, after.st_ino)
                    or (after.st_dev, after.st_ino) != (final_path_info.st_dev, final_path_info.st_ino)
                    or _stat_identity(opened) != _stat_identity(after)
                ):
                    raise DomainError(ErrorCode.RESOURCE_CONFLICT, "Target changed while it was being inspected.")
            finally:
                os.close(descriptor)
            if sys.platform == "win32" and not allow_missing:
                try:
                    native_parent_chain, target_handle_identity, native_raw = _windows_target_snapshot(
                        root, parts[:-1], parts[-1]
                    )
                except OSError as exc:
                    raise DomainError(
                        ErrorCode.RESOURCE_CONFLICT,
                        "Target could not be pinned through a safe native HANDLE.",
                    ) from exc
                if (
                    native_parent_chain != parent_handle_identities_before
                    or native_raw != raw
                ):
                    raise DomainError(
                        ErrorCode.RESOURCE_CONFLICT,
                        "Target identity or content changed between path and native HANDLE inspection.",
                    )
            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise DomainError(ErrorCode.INVALID_ARGUMENT, "Target file is not valid UTF-8 text.") from exc
            if "\x00" in content:
                raise DomainError(ErrorCode.INVALID_ARGUMENT, "Binary content is not supported.")
            size_bytes = len(raw)
            content_hash = hashlib.sha256(raw).hexdigest()
            target_state = {
                "exists": True,
                "stat": _stat_identity(after),
                "content_sha256": content_hash,
                "handle_identity": target_handle_identity,
            }

        try:
            parent_handle_identities_after = _windows_parent_handle_identities(root, parts[:-1])
        except OSError as exc:
            raise DomainError(
                ErrorCode.RESOURCE_CONFLICT,
                "Workspace parent chain changed or became inaccessible during inspection.",
            ) from exc
        if parent_handle_identities_before != parent_handle_identities_after:
            raise DomainError(
                ErrorCode.RESOURCE_CONFLICT,
                "Workspace parent identity changed while the resource was being inspected.",
            )

        canonical = {
            "workspace": workspace,
            "relative_path": "/".join(parts),
            "policy_version": policy_version,
            "root": _stat_identity(root_info),
            "parents": parent_chain,
            "parent_handle_identities": list(parent_handle_identities_after),
            "target": target_state,
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        fingerprint = hashlib.sha256(encoded).hexdigest()
        return ResourceSnapshot(
            workspace=workspace,
            relative_path="/".join(parts),
            exists=target_info is not None,
            content=content,
            content_sha256=content_hash,
            size_bytes=size_bytes,
            fingerprint=fingerprint,
            parent_handle_identities=parent_handle_identities_after,
            target_handle_identity=target_handle_identity,
        )
