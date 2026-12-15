"""Experimental Windows native-handle spike.

Read-only directory traversal only. This module is deliberately not wired to MCP,
approval, or any filesystem mutation service.
"""
from __future__ import annotations

import ctypes
import os
import ntpath
import re
import sys
from dataclasses import dataclass
from typing import Final

if sys.platform != "win32":
    # Importing the package is portable; attempting to instantiate this adapter is not.
    _WINDOWS = False
else:
    _WINDOWS = True

FILE_READ_ATTRIBUTES: Final = 0x0080
FILE_TRAVERSE: Final = 0x0020
SYNCHRONIZE: Final = 0x00100000
FILE_SHARE_READ: Final = 0x00000001
FILE_SHARE_WRITE: Final = 0x00000002
FILE_SHARE_DELETE: Final = 0x00000004
FILE_OPEN: Final = 0x00000001
FILE_OPEN_REPARSE_POINT: Final = 0x00200000
FILE_SYNCHRONOUS_IO_NONALERT: Final = 0x00000020
OBJ_CASE_INSENSITIVE: Final = 0x00000040
FILE_ATTRIBUTE_REPARSE_POINT: Final = 0x00000400
FILE_INFO_CLASS_STANDARD: Final = 1
FILE_INFO_CLASS_ATTRIBUTE_TAG: Final = 9
FILE_INFO_CLASS_ID: Final = 18
INVALID_HANDLE_VALUE: Final = ctypes.c_void_p(-1).value

_RESERVED_DOS_NAME = re.compile(
    r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$", re.IGNORECASE
)


class WindowsNativeFilesystemError(OSError):
    """A native operation failed or returned an object outside the supported profile."""


@dataclass(frozen=True, slots=True)
class WindowsFileIdentity:
    volume_serial: int
    file_id: bytes

    def __post_init__(self) -> None:
        if len(self.file_id) != 16:
            raise ValueError("Windows file IDs must contain exactly 16 bytes.")


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("MaximumLength", ctypes.c_ushort),
        ("Buffer", ctypes.c_void_p),
    ]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ulong),
        ("RootDirectory", ctypes.c_void_p),
        ("ObjectName", ctypes.POINTER(_UnicodeString)),
        ("Attributes", ctypes.c_ulong),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class _IoStatusBlock(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]


class _FileAttributeTagInfo(ctypes.Structure):
    _fields_ = [("FileAttributes", ctypes.c_ulong), ("ReparseTag", ctypes.c_ulong)]


class _FileStandardInfo(ctypes.Structure):
    _fields_ = [
        ("AllocationSize", ctypes.c_longlong),
        ("EndOfFile", ctypes.c_longlong),
        ("NumberOfLinks", ctypes.c_ulong),
        ("DeletePending", ctypes.c_ubyte),
        ("Directory", ctypes.c_ubyte),
    ]


class _FileIdInfo(ctypes.Structure):
    _fields_ = [("VolumeSerialNumber", ctypes.c_ulonglong), ("FileId", ctypes.c_ubyte * 16)]


def validate_component(component: str) -> str:
    """Validate one untrusted Windows path component without rewriting it."""
    if not isinstance(component, str) or not component:
        raise ValueError("A non-empty path component is required.")
    if component in {".", ".."} or any(ch in component for ch in ("/", "\\", ":")):
        raise ValueError("Path separators, dot components and alternate streams are forbidden.")
    if component.endswith((".", " ")) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in component):
        raise ValueError("Ambiguous trailing characters and control characters are forbidden.")
    if _RESERVED_DOS_NAME.fullmatch(component):
        raise ValueError("Reserved DOS device names are forbidden.")
    try:
        encoded = component.encode("utf-16-le", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("Invalid Unicode path component.") from exc
    if len(encoded) > 510:
        raise ValueError("Path component exceeds the supported 255 UTF-16 code-unit limit.")
    return component


def _windows_api():
    if not _WINDOWS:
        raise OSError("The Windows native filesystem spike is available only on Windows.")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")

    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
        ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.GetFileInformationByHandleEx.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong,
    ]
    kernel32.GetFileInformationByHandleEx.restype = ctypes.c_int

    ntdll.NtCreateFile.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong, ctypes.POINTER(_ObjectAttributes),
        ctypes.POINTER(_IoStatusBlock), ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
    ]
    ntdll.NtCreateFile.restype = ctypes.c_long
    ntdll.NtReadFile.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(_IoStatusBlock), ctypes.c_void_p, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_longlong), ctypes.POINTER(ctypes.c_ulong),
    ]
    ntdll.NtReadFile.restype = ctypes.c_long
    return kernel32, ntdll


def _query(handle: int, info_class: int, structure):
    kernel32, _ = _windows_api()
    value = structure()
    ok = kernel32.GetFileInformationByHandleEx(
        ctypes.c_void_p(handle), info_class, ctypes.byref(value), ctypes.sizeof(value)
    )
    if not ok:
        error = ctypes.get_last_error()
        raise ctypes.WinError(error)
    return value


def _identity(handle: int) -> WindowsFileIdentity:
    info = _query(handle, FILE_INFO_CLASS_ID, _FileIdInfo)
    return WindowsFileIdentity(int(info.VolumeSerialNumber), bytes(info.FileId))


class WindowsDirectoryHandle:
    """Owns one verified directory handle; parent handles remain caller-owned."""

    __slots__ = ("_handle", "_identity", "_closed")

    def __init__(self, handle: int) -> None:
        self._handle = int(handle)
        self._closed = False
        try:
            attrs = _query(self._handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, _FileAttributeTagInfo)
            standard = _query(self._handle, FILE_INFO_CLASS_STANDARD, _FileStandardInfo)
            if attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
                raise WindowsNativeFilesystemError("Reparse-point directories are not supported.")
            if not standard.Directory:
                raise WindowsNativeFilesystemError("The opened object is not a directory.")
            self._identity = _identity(self._handle)
        except BaseException:
            self.close()
            raise

    @classmethod
    def open_root(cls, path: str | os.PathLike[str]) -> "WindowsDirectoryHandle":
        """Open the configured root itself without following a reparse point at the leaf."""
        kernel32, _ = _windows_api()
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
        handle = kernel32.CreateFileW(
            raw_path,
            FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            3,  # OPEN_EXISTING
            0x02000000 | 0x00200000,  # BACKUP_SEMANTICS | OPEN_REPARSE_POINT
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

    def open_child_directory(self, component: str) -> "WindowsDirectoryHandle":
        """Open exactly one child relative to this held directory handle.

        FILE_DIRECTORY_FILE is intentionally omitted: Microsoft documents a closed
        compatibility list for that option which does not include FILE_OPEN_REPARSE_POINT.
        The returned handle is instead inspected and rejected unless it is a directory
        and not a reparse point.
        """
        self._ensure_open()
        validate_component(component)
        kernel32, ntdll = _windows_api()
        name_buffer = ctypes.create_unicode_buffer(component)
        name_bytes = len(component.encode("utf-16-le"))
        name = _UnicodeString(
            name_bytes,
            name_bytes + 2,
            ctypes.cast(name_buffer, ctypes.c_void_p).value,
        )
        attributes = _ObjectAttributes(
            ctypes.sizeof(_ObjectAttributes),
            self._handle,
            ctypes.pointer(name),
            OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        io_status = _IoStatusBlock()
        new_handle = ctypes.c_void_p()
        status = ntdll.NtCreateFile(
            ctypes.byref(new_handle),
            FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"NtCreateFile failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        return WindowsDirectoryHandle(new_handle.value)

    def close(self) -> None:
        if self._closed:
            return
        kernel32, _ = _windows_api()
        handle, self._handle = self._handle, 0
        self._closed = True
        if not kernel32.CloseHandle(ctypes.c_void_p(handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self) -> "WindowsDirectoryHandle":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
