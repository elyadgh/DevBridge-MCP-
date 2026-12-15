"""Authorized, bounded UTF-8 text reads over workspace-scoped byte readers.

This application service is intentionally not registered as an MCP tool yet.
It enforces process identity and workspace policy before touching the filesystem.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Protocol

from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import LocalIdentityProvider, RequestContext
from devbridge.workspaces import WorkspaceRegistry
from devbridge.windows_native_api import validate_component

MAX_TEXT_FILE_BYTES = 1024 * 1024
MAX_TEXT_OUTPUT_CHARS = 1_200_000
MAX_READ_CHUNK_BYTES = 64 * 1024


class WorkspaceByteReader(Protocol):
    """Read one bounded file from a workspace root without following links."""

    def read_bytes(self, workspace_root: Path, relative_path: str) -> bytes:
        """Return raw file bytes or raise a safe filesystem/domain error."""


def _canonical_parts(relative_path: str) -> tuple[str, ...]:
    if (
        not isinstance(relative_path, str)
        or not relative_path
        or relative_path.startswith(("/", "\\"))
        or "\\" in relative_path
        or "\x00" in relative_path
    ):
        raise DomainError(ErrorCode.INVALID_ARGUMENT, "A workspace-relative POSIX path is required.")
    parts = tuple(relative_path.split("/"))
    if any(not part or part in {".", ".."} for part in parts):
        raise DomainError(ErrorCode.PERMISSION_DENIED, "Path traversal and empty components are forbidden.")
    try:
        for part in parts:
            validate_component(part)
    except ValueError as exc:
        raise DomainError(ErrorCode.INVALID_ARGUMENT, "Path contains an unsupported Windows-compatible component.") from exc
    return parts


def _same_file_object(left: os.stat_result, right: os.stat_result) -> bool:
    """Compare the stable file identity fields exposed consistently by Python on Windows."""
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def _stat_signature(info: os.stat_result) -> tuple[int, ...]:
    return (
        int(info.st_dev),
        int(info.st_ino),
        int(info.st_mode),
        int(info.st_nlink),
        int(info.st_size),
        int(getattr(info, "st_mtime_ns", int(info.st_mtime * 1_000_000_000))),
        int(getattr(info, "st_ctime_ns", int(info.st_ctime * 1_000_000_000))),
    )


class PortableWorkspaceByteReader:
    """Bounded descriptor-based reader for non-Windows development and CI.

    Windows uses the handle-relative native adapter below. This portable reader
    performs no writes and rejects links/reparse points and observed identity changes.
    """

    def read_bytes(self, workspace_root: Path, relative_path: str) -> bytes:
        parts = _canonical_parts(relative_path)
        root = Path(workspace_root)
        current = root
        try:
            root_info = root.lstat()
            root_attrs = getattr(root_info, "st_file_attributes", 0)
            if (
                not stat.S_ISDIR(root_info.st_mode)
                or stat.S_ISLNK(root_info.st_mode)
                or root_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            ):
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Workspace root is not a safe directory.")
            for component in parts[:-1]:
                current = current / component
                info = current.lstat()
                attrs = getattr(info, "st_file_attributes", 0)
                if (
                    stat.S_ISLNK(info.st_mode)
                    or attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                    or not stat.S_ISDIR(info.st_mode)
                ):
                    raise DomainError(ErrorCode.PERMISSION_DENIED, "Parent path contains an unsafe object.")
            target = current / parts[-1]
            before = target.lstat()
        except DomainError:
            raise
        except FileNotFoundError as exc:
            raise DomainError(ErrorCode.NOT_FOUND, "File does not exist.") from exc
        except OSError as exc:
            raise DomainError(ErrorCode.OPERATION_FAILED, "File path could not be inspected.") from exc

        attrs = getattr(before, "st_file_attributes", 0)
        if (
            stat.S_ISLNK(before.st_mode)
            or attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            or not stat.S_ISREG(before.st_mode)
        ):
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Target is not a supported regular file.")
        if before.st_nlink != 1:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Files with multiple hard links are not supported.")
        if before.st_size > MAX_TEXT_FILE_BYTES:
            raise DomainError(ErrorCode.RESOURCE_LIMIT, "File exceeds the 1 MiB text-read limit.")

        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(target, flags)
        except FileNotFoundError as exc:
            raise DomainError(ErrorCode.NOT_FOUND, "File disappeared before it could be opened.") from exc
        except OSError as exc:
            raise DomainError(ErrorCode.OPERATION_FAILED, "File could not be opened safely.") from exc
        try:
            opened = os.fstat(descriptor)
            current_path = target.lstat()
            current_attrs = getattr(current_path, "st_file_attributes", 0)
            if (
                not stat.S_ISREG(opened.st_mode)
                or stat.S_ISLNK(current_path.st_mode)
                or current_attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                or not _same_file_object(opened, current_path)
            ):
                raise DomainError(ErrorCode.RESOURCE_CONFLICT, "File identity changed while it was being opened.")
            if opened.st_nlink != 1:
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Files with multiple hard links are not supported.")
            if opened.st_size > MAX_TEXT_FILE_BYTES:
                raise DomainError(ErrorCode.RESOURCE_LIMIT, "File exceeds the 1 MiB text-read limit.")

            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(descriptor, min(MAX_READ_CHUNK_BYTES, MAX_TEXT_FILE_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_TEXT_FILE_BYTES:
                    raise DomainError(ErrorCode.RESOURCE_LIMIT, "File grew beyond the 1 MiB text-read limit.")
            raw = b"".join(chunks)
            after = os.fstat(descriptor)
            final_path = target.lstat()
            if _stat_signature(opened) != _stat_signature(after) or not _same_file_object(after, final_path):
                raise DomainError(ErrorCode.RESOURCE_CONFLICT, "File changed during the read; content was discarded.")
            return raw
        except DomainError:
            raise
        except OSError as exc:
            raise DomainError(ErrorCode.OPERATION_FAILED, "File changed or became unavailable during the read.") from exc
        finally:
            os.close(descriptor)


class WindowsHandleByteReader:
    """Read from the held Windows leaf HANDLE using bounded NtReadFile calls."""

    def read_bytes(self, workspace_root: Path, relative_path: str) -> bytes:
        if sys.platform != "win32":
            raise OSError("WindowsHandleByteReader is available only on Windows.")
        from devbridge.windows_native_fs_leaf import (
            MAX_FILE_READ_SIZE,
            MAX_READ_CHUNK_SIZE as NATIVE_MAX_CHUNK,
            open_workspace_file,
        )
        from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
        from devbridge.windows_native_api import WindowsNativeFilesystemError

        parts = _canonical_parts(relative_path)
        native_relative = "\\".join(parts)
        try:
            with WindowsDirectoryChain.open_workspace_root(workspace_root) as chain:
                with open_workspace_file(chain, native_relative) as opened:
                    expected_size = opened.info.size
                    if expected_size > MAX_FILE_READ_SIZE or expected_size > MAX_TEXT_FILE_BYTES:
                        raise DomainError(ErrorCode.RESOURCE_LIMIT, "File exceeds the 1 MiB text-read limit.")
                    chunks: list[bytes] = []
                    offset = 0
                    while offset < expected_size:
                        requested = min(NATIVE_MAX_CHUNK, MAX_READ_CHUNK_BYTES, expected_size - offset)
                        chunk = opened.read_at(offset, requested)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        offset += len(chunk)
                    raw = b"".join(chunks)
                    if len(raw) != expected_size:
                        raise DomainError(
                            ErrorCode.RESOURCE_CONFLICT,
                            "The held file returned a short read; content was discarded.",
                        )
                    opened.verify_unchanged()
                    return raw
        except DomainError:
            raise
        except WindowsNativeFilesystemError as exc:
            raise DomainError(ErrorCode.OPERATION_FAILED, "Windows file handle read failed safely.") from exc
        except OSError as exc:
            raise DomainError(ErrorCode.OPERATION_FAILED, "Windows workspace file could not be read safely.") from exc


def default_byte_reader() -> WorkspaceByteReader:
    """Select the native handle-relative reader on Windows, portable reader elsewhere."""
    if sys.platform == "win32":
        return WindowsHandleByteReader()
    return PortableWorkspaceByteReader()


class WorkspaceTextReadService:
    """Authorize and decode one bounded workspace text file."""

    def __init__(
        self,
        identity: LocalIdentityProvider,
        policy: WorkspacePolicy,
        registry: WorkspaceRegistry,
        reader: WorkspaceByteReader | None = None,
    ) -> None:
        self._identity = identity
        self._policy = policy
        self._registry = registry
        self._reader = reader or default_byte_reader()

    def read_text_file(
        self,
        context: RequestContext,
        workspace_name: str,
        relative_path: str,
    ) -> dict[str, object]:
        # Authorization precedes registry lookup and all filesystem operations.
        self._identity.require_active(context)
        self._policy.authorize(context, workspace_name, WorkspaceOperation.FILE_READ)
        workspace = self._registry.get(workspace_name)
        raw = self._reader.read_bytes(workspace.root, relative_path)
        if not isinstance(raw, bytes):
            raise DomainError(ErrorCode.OPERATION_FAILED, "Byte reader returned an invalid result.")
        if len(raw) > MAX_TEXT_FILE_BYTES:
            raise DomainError(ErrorCode.RESOURCE_LIMIT, "File exceeds the 1 MiB text-read limit.")
        try:
            content = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "File is not valid UTF-8 text.") from exc
        if "\x00" in content:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "Binary/NUL content is not supported by the text reader.")
        if len(content) > MAX_TEXT_OUTPUT_CHARS:
            raise DomainError(ErrorCode.RESOURCE_LIMIT, "Decoded text exceeds the output character limit.")
        return {
            "workspace": workspace_name,
            "path": relative_path,
            "size_bytes": len(raw),
            "content": content,
        }
