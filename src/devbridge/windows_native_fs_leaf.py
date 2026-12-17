"""Read-only handle-relative regular-file opening for the Windows native resolver.

This module is an isolated security spike. It does not expose MCP tools or write files.
"""
from __future__ import annotations

import ctypes
import sys
from dataclasses import dataclass

from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_native_api import (
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_ID,
    FILE_INFO_CLASS_STANDARD,
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ,
    FILE_SYNCHRONOUS_IO_NONALERT,
    OBJ_CASE_INSENSITIVE,
    SYNCHRONIZE,
    STATUS_END_OF_FILE,
    FileAttributeTagInfo,
    FileIdInfo,
    FileStandardInfo,
    IoStatusBlock,
    ObjectAttributes,
    UnicodeString,
    WindowsFileIdentity,
    WindowsNativeFilesystemError,
    query_handle_info,
    validate_component,
    windows_api,
)

FILE_READ_DATA = 0x0001

# Existing callers retain the 1 MiB default. A narrowly scoped caller may
# request a larger per-handle cap, but never above the 256 MiB hard ceiling.
# Each native read remains limited to 64 KiB.
MAX_FILE_READ_SIZE = 1024 * 1024
MAX_FILE_READ_HARD_LIMIT = 256 * 1024 * 1024
MAX_READ_CHUNK_SIZE = 64 * 1024


def _validate_max_file_size(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("max_file_size must be an integer.")
    if value < 1 or value > MAX_FILE_READ_HARD_LIMIT:
        raise ValueError(
            f"max_file_size must be between 1 and {MAX_FILE_READ_HARD_LIMIT} bytes."
        )
    return value


def parse_relative_file_path(path: str) -> tuple[tuple[str, ...], str]:
    """Return parent directory components and a validated leaf name."""
    if not isinstance(path, str) or not path or path.startswith(("\\", "/")) or "/" in path:
        raise ValueError("A non-empty workspace-relative Windows path is required.")
    if path.endswith("\\"):
        raise ValueError("A file path cannot end with a directory separator.")
    parts = tuple(path.split("\\"))
    if any(not part for part in parts):
        raise ValueError("Empty path components are forbidden.")
    for part in parts:
        validate_component(part)
    return parts[:-1], parts[-1]


@dataclass(frozen=True, slots=True)
class WindowsOpenedFileInfo:
    identity: WindowsFileIdentity
    size: int
    link_count: int


class WindowsOpenedFile:
    """Owns a read-only regular-file HANDLE opened relative to a held parent."""

    __slots__ = ("_handle", "_closed", "_info", "_max_file_size")

    def __init__(self, handle: int, *, max_file_size: int = MAX_FILE_READ_SIZE) -> None:
        validated_max_file_size = _validate_max_file_size(max_file_size)
        self._handle = int(handle)
        self._closed = False
        self._max_file_size = validated_max_file_size
        try:
            self._info = self._inspect()
        except BaseException:
            self.close()
            raise

    @classmethod
    def open_relative(
        cls,
        parent_chain: WindowsDirectoryChain,
        leaf_name: str,
        *,
        max_file_size: int = MAX_FILE_READ_SIZE,
    ) -> "WindowsOpenedFile":
        max_file_size = _validate_max_file_size(max_file_size)
        if sys.platform != "win32":
            raise OSError("Windows native file opening is available only on Windows.")
        validate_component(leaf_name)
        parent_chain._ensure_open()
        _, ntdll = windows_api()

        name_buffer = ctypes.create_unicode_buffer(leaf_name)
        name_bytes = len(leaf_name.encode("utf-16-le", errors="strict"))
        name = UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_void_p).value,
        )
        attributes = ObjectAttributes(
            ctypes.sizeof(ObjectAttributes),
            parent_chain._handles[-1]._handle,
            ctypes.pointer(name),
            OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        io_status = IoStatusBlock()
        new_handle = ctypes.c_void_p()
        status = ntdll.NtCreateFile(
            ctypes.byref(new_handle),
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            0,
            # Deny ordinary write/delete opens while this read handle is alive.
            # Existing incompatible writer/deleter handles make this open fail closed.
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"NtCreateFile leaf open failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        if not new_handle.value:
            raise WindowsNativeFilesystemError("NtCreateFile returned an empty file handle.")
        return cls(new_handle.value, max_file_size=max_file_size)

    def _inspect(self) -> WindowsOpenedFileInfo:
        attrs = query_handle_info(self._handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo)
        standard = query_handle_info(self._handle, FILE_INFO_CLASS_STANDARD, FileStandardInfo)
        identity = query_handle_info(self._handle, FILE_INFO_CLASS_ID, FileIdInfo)

        if attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise WindowsNativeFilesystemError("Reparse-point leaf files are forbidden.")
        if standard.Directory:
            raise WindowsNativeFilesystemError("The requested leaf is a directory, not a regular file.")
        if standard.DeletePending:
            raise WindowsNativeFilesystemError("Delete-pending files are not supported.")
        if standard.NumberOfLinks != 1:
            raise WindowsNativeFilesystemError(
                "Files with hard-link counts other than one are forbidden."
            )
        return WindowsOpenedFileInfo(
            identity=WindowsFileIdentity(
                int(identity.VolumeSerialNumber), bytes(identity.FileId)
            ),
            size=int(standard.EndOfFile),
            link_count=int(standard.NumberOfLinks),
        )

    def read_at(self, offset: int, max_bytes: int) -> bytes:
        """Read a bounded byte range from this exact held file handle.

        Offsets are absolute byte offsets from the beginning of the file. No path
        is reopened and no shared file-pointer state is used. Ordinary write and
        delete opens are denied by the leaf handle's share mode. This is not a
        filesystem snapshot guarantee: unusual pre-existing mapped sections,
        filesystem filters, or storage faults are outside this spike's proof.
        """
        self._ensure_open()
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise ValueError("max_bytes must be an integer.")
        if max_bytes < 0 or max_bytes > MAX_READ_CHUNK_SIZE:
            raise ValueError(f"max_bytes must be between 0 and {MAX_READ_CHUNK_SIZE}.")
        if offset > self._max_file_size or offset + max_bytes > self._max_file_size:
            raise ValueError(f"Reads are limited to the first {self._max_file_size} bytes.")
        if max_bytes == 0:
            return b""

        before = self._inspect()
        if before != self._info:
            raise WindowsNativeFilesystemError(
                "File metadata changed after the read handle was opened."
            )
        if before.size > self._max_file_size:
            raise WindowsNativeFilesystemError(
                f"Files larger than {self._max_file_size} bytes cannot be read."
            )
        if offset >= before.size:
            return b""

        _, ntdll = windows_api()
        buffer = ctypes.create_string_buffer(max_bytes)
        io_status = IoStatusBlock()
        byte_offset = ctypes.c_longlong(offset)
        status = ntdll.NtReadFile(
            ctypes.c_void_p(self._handle),
            None,
            None,
            None,
            ctypes.byref(io_status),
            ctypes.cast(buffer, ctypes.c_void_p),
            max_bytes,
            ctypes.byref(byte_offset),
            None,
        )
        if status == STATUS_END_OF_FILE:
            data = b""
        elif status < 0:
            raise WindowsNativeFilesystemError(
                f"NtReadFile failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        else:
            transferred = int(io_status.Information)
            if transferred < 0 or transferred > max_bytes:
                raise WindowsNativeFilesystemError(
                    "NtReadFile returned an invalid transferred-byte count."
                )
            data = buffer.raw[:transferred]

        after = self._inspect()
        if after != before:
            raise WindowsNativeFilesystemError(
                "File metadata changed while the read was in progress; data was discarded."
            )
        return data

    def verify_unchanged(self) -> None:
        """Re-query metadata from the held HANDLE and reject observed changes."""
        self._ensure_open()
        current = self._inspect()
        if current != self._info:
            raise WindowsNativeFilesystemError(
                "File metadata changed since the read handle was opened."
            )

    @property
    def info(self) -> WindowsOpenedFileInfo:
        self._ensure_open()
        return self._info

    @property
    def closed(self) -> bool:
        return self._closed

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsNativeFilesystemError("File handle is already closed.")

    def close(self) -> None:
        if self._closed:
            return
        kernel32, _ = windows_api()
        handle, self._handle = self._handle, 0
        self._closed = True
        if not kernel32.CloseHandle(ctypes.c_void_p(handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self) -> "WindowsOpenedFile":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def open_workspace_file(
    chain: WindowsDirectoryChain,
    relative_path: str,
    *,
    max_file_size: int = MAX_FILE_READ_SIZE,
) -> WindowsOpenedFile:
    """Open a regular file beneath an already-resolved workspace root.

    Parent components are added to and retained by the supplied chain. The caller
    must keep the chain alive until the returned file handle is closed. The
    optional per-handle size cap defaults to 1 MiB and cannot exceed the hard cap.
    """
    parent_parts, leaf_name = parse_relative_file_path(relative_path)
    chain._ensure_open()
    for component in parent_parts:
        chain.descend(component)
    return WindowsOpenedFile.open_relative(chain, leaf_name, max_file_size=max_file_size)
