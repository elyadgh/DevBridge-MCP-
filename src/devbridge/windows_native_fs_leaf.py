"""Read-only handle-relative regular-file opening for the Windows native resolver.

This module is an isolated security spike. It does not expose MCP tools or write files.
"""
from __future__ import annotations

import ctypes
import os
import sys
from dataclasses import dataclass

from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_native_fs_spike import (
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_ID,
    FILE_INFO_CLASS_STANDARD,
    OBJ_CASE_INSENSITIVE,
    SYNCHRONIZE,
    WindowsFileIdentity,
    WindowsNativeFilesystemError,
    _FileAttributeTagInfo,
    _FileIdInfo,
    _FileStandardInfo,
    _ObjectAttributes,
    _UnicodeString,
    _IoStatusBlock,
    _windows_api,
)
from devbridge.windows_native_fs_spike import validate_component

FILE_READ_DATA = 0x0001
FILE_READ_ATTRIBUTES = 0x0080

# The content API is deliberately bounded. The 1 MiB file cap matches the
# portable read_text_file policy; each native read is further limited to 64 KiB.
MAX_FILE_READ_SIZE = 1024 * 1024
MAX_READ_CHUNK_SIZE = 64 * 1024
STATUS_END_OF_FILE = ctypes.c_long(0xC0000011).value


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

    __slots__ = ("_handle", "_closed", "_info")

    def __init__(self, handle: int) -> None:
        self._handle = int(handle)
        self._closed = False
        try:
            self._info = self._inspect()
        except BaseException:
            self.close()
            raise

    @classmethod
    def open_relative(
        cls, parent_chain: WindowsDirectoryChain, leaf_name: str
    ) -> "WindowsOpenedFile":
        if sys.platform != "win32":
            raise OSError("Windows native file opening is available only on Windows.")
        validate_component(leaf_name)
        parent_chain._ensure_open()
        _, ntdll = _windows_api()

        name_buffer = ctypes.create_unicode_buffer(leaf_name)
        name_bytes = len(leaf_name.encode("utf-16-le", errors="strict"))
        name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_void_p).value,
        )
        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            parent_chain._handles[-1]._handle,
            ctypes.pointer(name),
            OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        io_status = _IoStatusBlock()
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
        return cls(new_handle.value)

    def _inspect(self) -> WindowsOpenedFileInfo:
        kernel32, _ = _windows_api()
        attrs = _FileAttributeTagInfo()
        standard = _FileStandardInfo()
        identity = _FileIdInfo()
        for info_class, value in (
            (FILE_INFO_CLASS_ATTRIBUTE_TAG, attrs),
            (FILE_INFO_CLASS_STANDARD, standard),
            (FILE_INFO_CLASS_ID, identity),
        ):
            ok = kernel32.GetFileInformationByHandleEx(
                ctypes.c_void_p(self._handle),
                info_class,
                ctypes.byref(value),
                ctypes.sizeof(value),
            )
            if not ok:
                raise ctypes.WinError(ctypes.get_last_error())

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
        if offset > MAX_FILE_READ_SIZE or offset + max_bytes > MAX_FILE_READ_SIZE:
            raise ValueError(f"Reads are limited to the first {MAX_FILE_READ_SIZE} bytes.")
        if max_bytes == 0:
            return b""

        before = self._inspect()
        if before != self._info:
            raise WindowsNativeFilesystemError(
                "File metadata changed after the read handle was opened."
            )
        if before.size > MAX_FILE_READ_SIZE:
            raise WindowsNativeFilesystemError(
                f"Files larger than {MAX_FILE_READ_SIZE} bytes cannot be read."
            )
        if offset >= before.size:
            return b""

        _, ntdll = _windows_api()
        buffer = ctypes.create_string_buffer(max_bytes)
        io_status = _IoStatusBlock()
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
        kernel32, _ = _windows_api()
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
    chain: WindowsDirectoryChain, relative_path: str
) -> WindowsOpenedFile:
    """Open a regular file beneath an already-resolved workspace root.

    Parent components are added to and retained by the supplied chain. The caller
    must keep the chain alive until the returned file handle is closed.
    """
    parent_parts, leaf_name = parse_relative_file_path(relative_path)
    chain._ensure_open()
    for component in parent_parts:
        chain.descend(component)
    return WindowsOpenedFile.open_relative(chain, leaf_name)
