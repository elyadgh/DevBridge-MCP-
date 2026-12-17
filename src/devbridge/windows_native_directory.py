"""Handle-relative, read-only Windows directory enumeration.

Directory names are queried from a held directory HANDLE. Each entry is then opened
relative to that same HANDLE with FILE_OPEN_REPARSE_POINT and classified from
handle-derived metadata. No child path is reconstructed or reopened by pathname.
"""
from __future__ import annotations

import ctypes
import struct
import sys
from dataclasses import dataclass

from devbridge.windows_native_api import (
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_STANDARD,
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    FILE_SYNCHRONOUS_IO_NONALERT,
    OBJ_CASE_INSENSITIVE,
    STATUS_NO_MORE_FILES,
    SYNCHRONIZE,
    FileAttributeTagInfo,
    FileStandardInfo,
    IoStatusBlock,
    ObjectAttributes,
    UnicodeString,
    WindowsNativeFilesystemError,
    query_handle_info,
    validate_component,
    windows_api,
    file_identity,
)
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain

FILE_NAMES_INFORMATION_CLASS = 12
FILE_ATTRIBUTE_DEVICE = 0x00000040
DIRECTORY_QUERY_BUFFER_SIZE = 64 * 1024


@dataclass(frozen=True, slots=True)
class DirectoryListing:
    entries: list[dict[str, str | int]]
    truncated: bool


def parse_file_names_information(data: bytes) -> list[str]:
    """Parse a bounded FILE_NAMES_INFORMATION buffer, rejecting malformed records."""
    names: list[str] = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 12:
            raise WindowsNativeFilesystemError("Truncated FILE_NAMES_INFORMATION header.")
        next_offset, _file_index, name_length = struct.unpack_from("<III", data, offset)
        if name_length == 0 or name_length % 2:
            raise WindowsNativeFilesystemError("Invalid UTF-16 filename length in directory result.")
        record_end = offset + 12 + name_length
        if record_end > len(data):
            raise WindowsNativeFilesystemError("Filename extends beyond the directory result buffer.")
        try:
            name = data[offset + 12 : record_end].decode("utf-16-le", errors="strict")
            if name not in {".", ".."}:
                validate_component(name)
        except (UnicodeDecodeError, ValueError) as exc:
            raise WindowsNativeFilesystemError("Invalid filename in native directory result.") from exc
        if name not in {".", ".."}:
            names.append(name)

        if next_offset == 0:
            # The final record may include alignment padding in IoStatusBlock.Information.
            break
        if next_offset < 12 + name_length or next_offset % 4 or offset + next_offset > len(data):
            raise WindowsNativeFilesystemError("Invalid FILE_NAMES_INFORMATION record offset.")
        offset += next_offset
    return names


def _query_names(directory_handle: int, maximum: int) -> tuple[list[str], bool]:
    """Read at most maximum names plus one truncation sentinel from a held HANDLE."""
    if sys.platform != "win32":
        raise OSError("Native Windows directory enumeration is available only on Windows.")
    _, ntdll = windows_api()
    names: list[str] = []
    restart_scan = True

    while len(names) <= maximum:
        buffer = ctypes.create_string_buffer(DIRECTORY_QUERY_BUFFER_SIZE)
        io_status = IoStatusBlock()
        status = ntdll.NtQueryDirectoryFile(
            ctypes.c_void_p(directory_handle),
            None,
            None,
            None,
            ctypes.byref(io_status),
            ctypes.cast(buffer, ctypes.c_void_p),
            DIRECTORY_QUERY_BUFFER_SIZE,
            FILE_NAMES_INFORMATION_CLASS,
            0,
            None,
            1 if restart_scan else 0,
        )
        restart_scan = False
        if status == STATUS_NO_MORE_FILES:
            return names, False
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"NtQueryDirectoryFile failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        transferred = int(io_status.Information)
        if transferred <= 0 or transferred > DIRECTORY_QUERY_BUFFER_SIZE:
            raise WindowsNativeFilesystemError("NtQueryDirectoryFile returned an invalid buffer length.")
        names.extend(parse_file_names_information(buffer.raw[:transferred]))
        if len(names) > maximum:
            return names[: maximum + 1], True

    return names[: maximum + 1], len(names) > maximum


def _inspect_entry(parent_handle: int, name_value: str) -> dict[str, str | int]:
    """Open one child relative to the held parent and classify only handle metadata."""
    validate_component(name_value)
    kernel32, ntdll = windows_api()
    name_buffer = ctypes.create_unicode_buffer(name_value)
    name_bytes = len(name_value.encode("utf-16-le", errors="strict"))
    name = UnicodeString(name_bytes, name_bytes + 2, ctypes.cast(name_buffer, ctypes.c_void_p).value)
    attributes = ObjectAttributes(
        ctypes.sizeof(ObjectAttributes),
        parent_handle,
        ctypes.pointer(name),
        OBJ_CASE_INSENSITIVE,
        None,
        None,
    )
    io_status = IoStatusBlock()
    child_handle = ctypes.c_void_p()
    status = ntdll.NtCreateFile(
        ctypes.byref(child_handle),
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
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
    if status < 0 or not child_handle.value:
        return {"name": name_value, "type": "unavailable"}

    try:
        attrs = query_handle_info(
            child_handle.value, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo
        )
        standard = query_handle_info(
            child_handle.value, FILE_INFO_CLASS_STANDARD, FileStandardInfo
        )
        identity = file_identity(child_handle.value)
        identity_token = f"{identity.volume_serial:016x}:{identity.file_id.hex()}"
        common = {
            "name": name_value,
            "identity": identity_token,
            "link_count": int(standard.NumberOfLinks),
        }
        if attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            return {**common, "type": "blocked_link"}
        if standard.DeletePending or attrs.FileAttributes & FILE_ATTRIBUTE_DEVICE:
            return {**common, "type": "unsupported"}
        if standard.Directory:
            return {**common, "type": "directory"}
        if standard.EndOfFile < 0:
            return {**common, "type": "unavailable"}
        return {**common, "type": "file", "size": int(standard.EndOfFile)}
    except OSError:
        return {"name": name_value, "type": "unavailable"}
    finally:
        if not kernel32.CloseHandle(child_handle):
            # A close failure is a native resource-management failure, not a safe listing.
            raise ctypes.WinError(ctypes.get_last_error())


def list_directory_from_chain(
    chain: WindowsDirectoryChain, *, max_entries: int
) -> DirectoryListing:
    """Enumerate and classify one directory without resolving child paths by name."""
    chain._ensure_open()
    parent_handle = chain._handles[-1]._handle
    names, truncated = _query_names(parent_handle, max_entries)
    entries = [_inspect_entry(parent_handle, name) for name in names]
    entries.sort(key=lambda item: str(item["name"]).casefold())
    if truncated:
        entries = entries[:max_entries]
    return DirectoryListing(entries=entries, truncated=truncated)
