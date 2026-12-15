"""Shared, typed Windows native API declarations for the read-only filesystem spike.

All ctypes ABI declarations and native function signatures live here so consumers
do not import private structures across modules. Mutation APIs are declared for
isolated, separately tested adapters; this module does not invoke them itself.
"""
from __future__ import annotations

import ctypes
import re
import sys
from dataclasses import dataclass
from typing import Final

FILE_READ_ATTRIBUTES: Final = 0x0080
FILE_READ_DATA: Final = 0x0001
FILE_TRAVERSE: Final = 0x0020
FILE_LIST_DIRECTORY: Final = 0x0001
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
STATUS_END_OF_FILE: Final = ctypes.c_long(0xC0000011).value
STATUS_OBJECT_NAME_NOT_FOUND: Final = ctypes.c_long(0xC0000034).value
STATUS_NO_MORE_FILES: Final = ctypes.c_long(0x80000006).value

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


class UnicodeString(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("MaximumLength", ctypes.c_ushort),
        ("Buffer", ctypes.c_void_p),
    ]


class ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ulong),
        ("RootDirectory", ctypes.c_void_p),
        ("ObjectName", ctypes.POINTER(UnicodeString)),
        ("Attributes", ctypes.c_ulong),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class IoStatusBlock(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]


class FileAttributeTagInfo(ctypes.Structure):
    _fields_ = [("FileAttributes", ctypes.c_ulong), ("ReparseTag", ctypes.c_ulong)]


class FileStandardInfo(ctypes.Structure):
    _fields_ = [
        ("AllocationSize", ctypes.c_longlong),
        ("EndOfFile", ctypes.c_longlong),
        ("NumberOfLinks", ctypes.c_ulong),
        ("DeletePending", ctypes.c_ubyte),
        ("Directory", ctypes.c_ubyte),
    ]


class FileIdInfo(ctypes.Structure):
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


def validate_abi_layout() -> None:
    """Fail closed if ctypes structure sizes differ from the supported Windows ABI."""
    pointer_size = ctypes.sizeof(ctypes.c_void_p)
    if pointer_size not in (4, 8):
        raise WindowsNativeFilesystemError("Unsupported Windows pointer width.")
    expected = {
        UnicodeString: 16 if pointer_size == 8 else 8,
        ObjectAttributes: 48 if pointer_size == 8 else 24,
        IoStatusBlock: 16 if pointer_size == 8 else 8,
        FileAttributeTagInfo: 8,
        FileStandardInfo: 24,
        FileIdInfo: 24,
    }
    mismatches = [
        f"{structure.__name__}={ctypes.sizeof(structure)} (expected {size})"
        for structure, size in expected.items()
        if ctypes.sizeof(structure) != size
    ]
    if mismatches:
        raise WindowsNativeFilesystemError(
            "Windows native structure ABI mismatch: " + ", ".join(mismatches)
        )


def windows_api():
    """Load native libraries and configure every signature exactly once per call."""
    if sys.platform != "win32":
        raise OSError("The Windows native filesystem spike is available only on Windows.")
    validate_abi_layout()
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
    kernel32.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetDriveTypeW.restype = ctypes.c_uint
    kernel32.GetVolumeInformationW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint),
        ctypes.POINTER(ctypes.c_uint), ctypes.c_wchar_p, ctypes.c_uint,
    ]
    kernel32.GetVolumeInformationW.restype = ctypes.c_int
    kernel32.WriteFile.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = ctypes.c_int
    kernel32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
    kernel32.FlushFileBuffers.restype = ctypes.c_int
    kernel32.SetFileInformationByHandle.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong,
    ]
    kernel32.SetFileInformationByHandle.restype = ctypes.c_int

    ntdll.NtCreateFile.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong, ctypes.POINTER(ObjectAttributes),
        ctypes.POINTER(IoStatusBlock), ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
    ]
    ntdll.NtCreateFile.restype = ctypes.c_long
    ntdll.NtSetInformationFile.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(IoStatusBlock), ctypes.c_void_p,
        ctypes.c_ulong, ctypes.c_int,
    ]
    ntdll.NtSetInformationFile.restype = ctypes.c_long
    ntdll.NtReadFile.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(IoStatusBlock), ctypes.c_void_p, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_longlong), ctypes.POINTER(ctypes.c_ulong),
    ]
    ntdll.NtReadFile.restype = ctypes.c_long
    ntdll.NtQueryDirectoryFile.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(IoStatusBlock), ctypes.c_void_p, ctypes.c_ulong,
        ctypes.c_int, ctypes.c_ubyte, ctypes.POINTER(UnicodeString), ctypes.c_ubyte,
    ]
    ntdll.NtQueryDirectoryFile.restype = ctypes.c_long
    return kernel32, ntdll


def query_handle_info(handle: int, info_class: int, structure_type):
    """Return one validated information structure queried from an open HANDLE."""
    kernel32, _ = windows_api()
    value = structure_type()
    ok = kernel32.GetFileInformationByHandleEx(
        ctypes.c_void_p(handle), info_class, ctypes.byref(value), ctypes.sizeof(value)
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    return value


def file_identity(handle: int) -> WindowsFileIdentity:
    info = query_handle_info(handle, FILE_INFO_CLASS_ID, FileIdInfo)
    return WindowsFileIdentity(int(info.VolumeSerialNumber), bytes(info.FileId))
