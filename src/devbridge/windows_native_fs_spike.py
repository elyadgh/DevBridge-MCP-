"""Experimental Windows native-handle spike.

Read-only directory traversal only. This module is deliberately not wired to MCP,
approval, or any filesystem mutation service.
"""
from __future__ import annotations

import ctypes
import ntpath
import os

from devbridge.windows_native_api import (
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_STANDARD,
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
    FILE_LIST_DIRECTORY,
    FILE_SHARE_DELETE,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_TRAVERSE,
    INVALID_HANDLE_VALUE,
    OBJ_CASE_INSENSITIVE,
    SYNCHRONIZE,
    FileAttributeTagInfo,
    FileStandardInfo,
    IoStatusBlock,
    ObjectAttributes,
    UnicodeString,
    WindowsFileIdentity,
    WindowsNativeFilesystemError,
    file_identity,
    query_handle_info,
    validate_component,
    windows_api,
)


class WindowsDirectoryHandle:
    """Owns one verified directory handle; parent handles remain caller-owned."""

    __slots__ = ("_handle", "_identity", "_closed")

    def __init__(self, handle: int) -> None:
        self._handle = int(handle)
        self._closed = False
        try:
            attrs = query_handle_info(self._handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo)
            standard = query_handle_info(self._handle, FILE_INFO_CLASS_STANDARD, FileStandardInfo)
            if attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
                raise WindowsNativeFilesystemError("Reparse-point directories are not supported.")
            if not standard.Directory:
                raise WindowsNativeFilesystemError("The opened object is not a directory.")
            self._identity = file_identity(self._handle)
        except BaseException:
            self.close()
            raise

    @classmethod
    def open_root(
        cls,
        path: str | os.PathLike[str],
        *,
        list_access: bool = False,
    ) -> "WindowsDirectoryHandle":
        """Open the local drive root. The workspace path is walked by held child handles."""
        kernel32, _ = windows_api()
        raw_path = os.fspath(path)
        drive, _ = ntpath.splitdrive(raw_path) if isinstance(raw_path, str) else ("", "")
        if (
            not isinstance(raw_path, str)
            or not os.path.isabs(raw_path)
            or raw_path.startswith(("\\\\", "//"))
            or len(drive) != 2
            or drive[1] != ":"
        ):
            raise ValueError("Workspace root must be an absolute local drive path; UNC/device paths are forbidden.")
        desired_access = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE
        if list_access:
            desired_access |= FILE_LIST_DIRECTORY
        handle = kernel32.CreateFileW(
            raw_path,
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            3,
            0x02000000 | FILE_OPEN_REPARSE_POINT,
            None,
        )
        if handle in (None, INVALID_HANDLE_VALUE):
            raise ctypes.WinError(ctypes.get_last_error())
        return cls(handle)

    @property
    def identity(self) -> WindowsFileIdentity:
        self._ensure_open()
        return self._identity

    @property
    def closed(self) -> bool:
        return self._closed

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsNativeFilesystemError("Directory handle is already closed.")

    def open_child_directory(
        self,
        component: str,
        *,
        list_access: bool = False,
        deny_delete_share: bool = False,
        deny_write_share: bool = False,
    ) -> "WindowsDirectoryHandle":
        """Open one child relative to this held directory handle, then inspect its HANDLE."""
        self._ensure_open()
        validate_component(component)
        _, ntdll = windows_api()
        name_buffer = ctypes.create_unicode_buffer(component)
        name_bytes = len(component.encode("utf-16-le", errors="strict"))
        name = UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_void_p).value,
        )
        attributes = ObjectAttributes(
            ctypes.sizeof(ObjectAttributes),
            self._handle,
            ctypes.pointer(name),
            OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        io_status = IoStatusBlock()
        new_handle = ctypes.c_void_p()
        desired_access = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE
        if list_access:
            desired_access |= FILE_LIST_DIRECTORY
        share_access = FILE_SHARE_READ
        if not deny_write_share:
            share_access |= FILE_SHARE_WRITE
        if not deny_delete_share:
            share_access |= FILE_SHARE_DELETE
        status = ntdll.NtCreateFile(
            ctypes.byref(new_handle),
            desired_access,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            0,
            share_access,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"NtCreateFile failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        if not new_handle.value:
            raise WindowsNativeFilesystemError("NtCreateFile returned an empty directory handle.")
        return WindowsDirectoryHandle(new_handle.value)

    def close(self) -> None:
        if self._closed:
            return
        kernel32, _ = windows_api()
        handle, self._handle = self._handle, 0
        self._closed = True
        if not kernel32.CloseHandle(ctypes.c_void_p(handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self) -> "WindowsDirectoryHandle":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
