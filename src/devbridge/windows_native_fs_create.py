"""Isolated create-only Windows file publication using held NTFS handles.

This adapter writes a random same-directory staging object, flushes it, and
publishes it with a handle-relative rename that refuses to replace an existing
name. It is not registered with MCP and is not connected to approval consumption.
"""
from __future__ import annotations

import ctypes
import hashlib
import secrets
import sys
from dataclasses import dataclass
from os import PathLike
from typing import Final

from devbridge.windows_native_api import (
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_ID,
    FILE_INFO_CLASS_STANDARD,
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    FILE_SYNCHRONOUS_IO_NONALERT,
    INVALID_HANDLE_VALUE,
    OBJ_CASE_INSENSITIVE,
    STATUS_END_OF_FILE,
    STATUS_OBJECT_NAME_NOT_FOUND,
    SYNCHRONIZE,
    FileAttributeTagInfo,
    FileIdInfo,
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
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain

FILE_READ_DATA: Final = 0x0001
FILE_WRITE_DATA: Final = 0x0002
DELETE: Final = 0x00010000
FILE_ATTRIBUTE_NORMAL: Final = 0x00000080
FILE_NON_DIRECTORY_FILE: Final = 0x00000040
FILE_CREATE: Final = 0x00000002
FILE_INFO_CLASS_RENAME: Final = 10
FILE_INFO_CLASS_DISPOSITION: Final = 4
MAX_CREATE_BYTES: Final = 8 * 1024
MAX_NATIVE_WRITE: Final = 64 * 1024
_STAGE_PREFIX: Final = ".__devbridge_stage__"


@dataclass(frozen=True, slots=True)
class WindowsCreateResult:
    """Verified identity and content digest for one newly published file."""

    identity: WindowsFileIdentity
    size_bytes: int
    sha256: str


def _parse_workspace_relative_path(path: str) -> tuple[tuple[str, ...], str]:
    """Parse the application-layer forward-slash path without normalizing it."""
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
        raise ValueError("A non-empty workspace-relative path using forward slashes is required.")
    parts = tuple(path.split("/"))
    if any(not part for part in parts):
        raise ValueError("Empty path components are forbidden.")
    for part in parts:
        validate_component(part)
    return parts[:-1], parts[-1]


def _relative_object_attributes(parent_handle: int, component: str):
    validate_component(component)
    name_buffer = ctypes.create_unicode_buffer(component)
    name_bytes = len(component.encode("utf-16-le", errors="strict"))
    name = UnicodeString(
        name_bytes,
        name_bytes + 2,
        ctypes.cast(name_buffer, ctypes.c_void_p).value,
    )
    attributes = ObjectAttributes(
        ctypes.sizeof(ObjectAttributes),
        parent_handle,
        ctypes.pointer(name),
        OBJ_CASE_INSENSITIVE,
        None,
        None,
    )
    return name_buffer, name, attributes


def _inspect_regular_file(handle: int) -> tuple[WindowsFileIdentity, int, int]:
    attrs = query_handle_info(handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo)
    standard = query_handle_info(handle, FILE_INFO_CLASS_STANDARD, FileStandardInfo)
    identity = file_identity(handle)
    if attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
        raise WindowsNativeFilesystemError("A reparse-point file cannot be published.")
    if standard.Directory:
        raise WindowsNativeFilesystemError("The created object is a directory, not a regular file.")
    if standard.DeletePending:
        raise WindowsNativeFilesystemError("The created file is already delete-pending.")
    if standard.NumberOfLinks != 1:
        raise WindowsNativeFilesystemError("The created file has an unsupported hard-link count.")
    size = int(standard.EndOfFile)
    if size < 0 or size > MAX_CREATE_BYTES:
        raise WindowsNativeFilesystemError("The created file exceeds the supported size limit.")
    return identity, size, int(standard.NumberOfLinks)


class WindowsStagedFile:
    """Owns one exclusive staging HANDLE until publication and verification finish."""

    __slots__ = ("_handle", "_closed")

    def __init__(self, handle: int) -> None:
        self._handle = int(handle)
        self._closed = False

    @classmethod
    def create_relative(cls, parent: WindowsDirectoryChain, stage_name: str) -> "WindowsStagedFile":
        if sys.platform != "win32":
            raise OSError("Windows staged publication is available only on Windows.")
        parent._ensure_open()
        # Keep the name buffer and UNICODE_STRING alive until NtCreateFile returns.
        name_buffer, name, attributes = _relative_object_attributes(
            parent._handles[-1]._handle, stage_name
        )
        _, ntdll = windows_api()
        io_status = IoStatusBlock()
        new_handle = ctypes.c_void_p()
        desired_access = (
            FILE_READ_DATA
            | FILE_WRITE_DATA
            | FILE_READ_ATTRIBUTES
            | DELETE
            | SYNCHRONIZE
        )
        # Readers may inspect a random stage name, but no other handle can write,
        # rename, or delete it while this handle is held.
        status = ntdll.NtCreateFile(
            ctypes.byref(new_handle),
            desired_access,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ,
            FILE_CREATE,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
            None,
            0,
        )
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"Exclusive staging-file creation failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        if not new_handle.value or new_handle.value == INVALID_HANDLE_VALUE:
            raise WindowsNativeFilesystemError("NtCreateFile returned an invalid staging handle.")
        result = cls(int(new_handle.value))
        try:
            _inspect_regular_file(result._handle)
        except BaseException:
            try:
                result.mark_delete()
            except OSError:
                pass
            result.close()
            raise
        return result

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsNativeFilesystemError("Staging handle is already closed.")

    def write_all(self, data: bytes) -> None:
        """Write every byte through the held handle; reject zero/short progress."""
        self._ensure_open()
        if not isinstance(data, bytes) or len(data) > MAX_CREATE_BYTES:
            raise ValueError("Staged content must be bytes within the 8 KiB limit.")
        kernel32, _ = windows_api()
        offset = 0
        while offset < len(data):
            chunk = data[offset : offset + MAX_NATIVE_WRITE]
            buffer = ctypes.create_string_buffer(chunk, len(chunk))
            written = ctypes.c_ulong()
            ok = kernel32.WriteFile(
                ctypes.c_void_p(self._handle),
                ctypes.cast(buffer, ctypes.c_void_p),
                len(chunk),
                ctypes.byref(written),
                None,
            )
            if not ok:
                raise ctypes.WinError(ctypes.get_last_error())
            count = int(written.value)
            if count <= 0 or count > len(chunk):
                raise WindowsNativeFilesystemError("WriteFile made no valid forward progress.")
            offset += count
        if offset != len(data):
            raise WindowsNativeFilesystemError("The staged write did not complete.")

    def flush(self) -> None:
        """Flush staged file data before the namespace publication step."""
        self._ensure_open()
        kernel32, _ = windows_api()
        if not kernel32.FlushFileBuffers(ctypes.c_void_p(self._handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def _read_exact(self, expected_size: int) -> bytes:
        """Read back the exact bytes from this same held HANDLE using explicit offsets."""
        self._ensure_open()
        if expected_size < 0 or expected_size > MAX_CREATE_BYTES:
            raise ValueError("Invalid staged read-back size.")
        _, ntdll = windows_api()
        chunks: list[bytes] = []
        offset = 0
        while offset < expected_size:
            requested = min(MAX_NATIVE_WRITE, expected_size - offset)
            buffer = ctypes.create_string_buffer(requested)
            io_status = IoStatusBlock()
            byte_offset = ctypes.c_longlong(offset)
            status = ntdll.NtReadFile(
                ctypes.c_void_p(self._handle),
                None,
                None,
                None,
                ctypes.byref(io_status),
                buffer,
                requested,
                ctypes.byref(byte_offset),
                None,
            )
            if status == STATUS_END_OF_FILE:
                break
            if status < 0:
                raise WindowsNativeFilesystemError(
                    f"Staged read-back failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
                )
            count = int(io_status.Information)
            if count <= 0 or count > requested:
                raise WindowsNativeFilesystemError("Staged read-back returned an invalid byte count.")
            chunks.append(ctypes.string_at(buffer, count))
            offset += count
        result = b"".join(chunks)
        if len(result) != expected_size:
            raise WindowsNativeFilesystemError("Staged read-back was shorter than the approved content.")
        return result

    def publish_no_replace(self, parent: WindowsDirectoryChain, target_name: str) -> None:
        """Rename this exact HANDLE to a name relative to the held parent, never replacing."""
        self._ensure_open()
        parent._ensure_open()
        validate_component(target_name)
        filename = target_name.encode("utf-16-le", errors="strict")
        pointer_size = ctypes.sizeof(ctypes.c_void_p)
        root_offset = (1 + pointer_size - 1) // pointer_size * pointer_size
        length_offset = root_offset + pointer_size
        name_offset = length_offset + ctypes.sizeof(ctypes.c_ulong)
        total_size = name_offset + len(filename)
        info = ctypes.create_string_buffer(total_size)
        # FILE_RENAME_INFO: ReplaceIfExists=FALSE; RootDirectory=held parent HANDLE;
        # FileNameLength is bytes, followed by a non-NUL-terminated UTF-16 name.
        ctypes.c_ubyte.from_buffer(info, 0).value = 0
        ctypes.cast(ctypes.addressof(info) + root_offset, ctypes.POINTER(ctypes.c_void_p)).contents.value = (
            parent._handles[-1]._handle
        )
        ctypes.c_uint32.from_buffer(info, length_offset).value = len(filename)
        ctypes.memmove(ctypes.addressof(info) + name_offset, filename, len(filename))
        _, ntdll = windows_api()
        io_status = IoStatusBlock()
        status = ntdll.NtSetInformationFile(
            ctypes.c_void_p(self._handle),
            ctypes.byref(io_status),
            ctypes.cast(info, ctypes.c_void_p),
            total_size,
            FILE_INFO_CLASS_RENAME,
        )
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"Handle-relative no-replace rename failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )

    def mark_delete(self) -> None:
        """Delete only the file object represented by this exact HANDLE."""
        self._ensure_open()
        kernel32, _ = windows_api()
        disposition = ctypes.c_ubyte(1)
        ok = kernel32.SetFileInformationByHandle(
            ctypes.c_void_p(self._handle),
            FILE_INFO_CLASS_DISPOSITION,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    def inspect(self) -> tuple[WindowsFileIdentity, int, int]:
        self._ensure_open()
        return _inspect_regular_file(self._handle)

    def close(self) -> None:
        if self._closed:
            return
        kernel32, _ = windows_api()
        handle, self._handle = self._handle, 0
        self._closed = True
        if not kernel32.CloseHandle(ctypes.c_void_p(handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self) -> "WindowsStagedFile":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


class WindowsRecoveryFile:
    """Owns an existing file HANDLE opened relative to a held parent directory.

    The open is no-follow and read-only to other processes. A stage handle may
    additionally request DELETE access so cleanup can target this exact object.
    """

    __slots__ = ("_handle", "_closed", "_delete_access")

    def __init__(self, handle: int, *, delete_access: bool) -> None:
        self._handle = int(handle)
        self._closed = False
        self._delete_access = delete_access

    @classmethod
    def open_relative(
        cls,
        parent: WindowsDirectoryChain,
        component: str,
        *,
        delete_access: bool = False,
    ) -> "WindowsRecoveryFile | None":
        """Open one existing leaf by held-parent HANDLE; None means confirmed name absence."""
        if sys.platform != "win32":
            raise OSError("Windows recovery file handles are available only on Windows.")
        if not isinstance(delete_access, bool):
            raise TypeError("delete_access must be a boolean.")
        parent._ensure_open()
        validate_component(component)
        name_buffer, name, attributes = _relative_object_attributes(
            parent._handles[-1]._handle, component
        )
        _, ntdll = windows_api()
        io_status = IoStatusBlock()
        handle = ctypes.c_void_p()
        desired_access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
        if delete_access:
            desired_access |= DELETE
        status = ntdll.NtCreateFile(
            ctypes.byref(handle),
            desired_access,
            ctypes.byref(attributes),
            ctypes.byref(io_status),
            None,
            0,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
            None,
            0,
        )
        if status == STATUS_OBJECT_NAME_NOT_FOUND:
            return None
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"Handle-relative recovery open failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        if not handle.value or handle.value == INVALID_HANDLE_VALUE:
            raise WindowsNativeFilesystemError("Recovery open returned an invalid file HANDLE.")
        result = cls(int(handle.value), delete_access=delete_access)
        try:
            result.inspect()
        except BaseException:
            result.close()
            raise
        return result

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsNativeFilesystemError("Recovery file HANDLE is already closed.")

    def inspect(self) -> tuple[WindowsFileIdentity, int, int]:
        self._ensure_open()
        return _inspect_regular_file(self._handle)

    def read_digest(self) -> tuple[WindowsFileIdentity, int, str]:
        """Hash bounded content from this same HANDLE and recheck its metadata."""
        identity_before, size_before, links_before = self.inspect()
        _, ntdll = windows_api()
        chunks: list[bytes] = []
        offset = 0
        while offset < size_before:
            requested = min(MAX_NATIVE_WRITE, size_before - offset)
            buffer = ctypes.create_string_buffer(requested)
            io_status = IoStatusBlock()
            byte_offset = ctypes.c_longlong(offset)
            status = ntdll.NtReadFile(
                ctypes.c_void_p(self._handle),
                None,
                None,
                None,
                ctypes.byref(io_status),
                buffer,
                requested,
                ctypes.byref(byte_offset),
                None,
            )
            if status == STATUS_END_OF_FILE:
                break
            if status < 0:
                raise WindowsNativeFilesystemError(
                    f"Recovery read failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
                )
            count = int(io_status.Information)
            if count <= 0 or count > requested:
                raise WindowsNativeFilesystemError("Recovery read returned an invalid byte count.")
            chunks.append(ctypes.string_at(buffer, count))
            offset += count
        content = b"".join(chunks)
        if len(content) != size_before:
            raise WindowsNativeFilesystemError("Recovery read did not return the complete file.")
        identity_after, size_after, links_after = self.inspect()
        if (
            identity_after != identity_before
            or size_after != size_before
            or links_after != links_before
        ):
            raise WindowsNativeFilesystemError("Recovery file metadata changed during same-HANDLE read.")
        return identity_before, size_before, hashlib.sha256(content).hexdigest()

    def mark_delete(self, expected_identity: WindowsFileIdentity) -> None:
        """Mark only this exact, single-link file object for deletion."""
        self._ensure_open()
        if not self._delete_access:
            raise WindowsNativeFilesystemError("This recovery HANDLE was not opened with DELETE access.")
        if not isinstance(expected_identity, WindowsFileIdentity):
            raise TypeError("expected_identity must be a Windows file identity.")
        identity, _, links = self.inspect()
        if identity != expected_identity:
            raise WindowsNativeFilesystemError("Recovery cleanup HANDLE identity does not match the journal.")
        if links != 1:
            raise WindowsNativeFilesystemError("Recovery cleanup refuses a file with multiple hard links.")
        kernel32, _ = windows_api()
        disposition = ctypes.c_ubyte(1)
        ok = kernel32.SetFileInformationByHandle(
            ctypes.c_void_p(self._handle),
            FILE_INFO_CLASS_DISPOSITION,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self) -> None:
        if self._closed:
            return
        kernel32, _ = windows_api()
        handle, self._handle = self._handle, 0
        self._closed = True
        if not kernel32.CloseHandle(ctypes.c_void_p(handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self) -> "WindowsRecoveryFile":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def _verify_published_name(
    parent: WindowsDirectoryChain,
    leaf_name: str,
    expected_identity: WindowsFileIdentity,
) -> None:
    """Reopen the published leaf relative to the same parent and compare file IDs."""
    # Keep the name buffer and UNICODE_STRING alive until NtCreateFile returns.
    name_buffer, name, attributes = _relative_object_attributes(
        parent._handles[-1]._handle, leaf_name
    )
    _, ntdll = windows_api()
    io_status = IoStatusBlock()
    handle = ctypes.c_void_p()
    status = ntdll.NtCreateFile(
        ctypes.byref(handle),
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        ctypes.byref(attributes),
        ctypes.byref(io_status),
        None,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        None,
        0,
    )
    if status < 0:
        raise WindowsNativeFilesystemError(
            f"Published-name verification failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
        )
    if not handle.value:
        raise WindowsNativeFilesystemError("Published-name verification returned an invalid handle.")
    try:
        actual_identity, _, _ = _inspect_regular_file(int(handle.value))
        if actual_identity != expected_identity:
            raise WindowsNativeFilesystemError(
                "The published name no longer identifies the file created by this operation."
            )
    finally:
        kernel32, _ = windows_api()
        if not kernel32.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


class WindowsCreateOnlyAdapter:
    """Create one new UTF-8 file through an exclusive stage and no-replace rename."""

    def create(
        self,
        workspace_root: str | PathLike[str],
        relative_path: str,
        content: bytes,
        *,
        expected_parent_handle_identities: tuple[str, ...],
    ) -> WindowsCreateResult:
        if sys.platform != "win32":
            raise OSError("Windows create-only publication is available only on Windows.")
        if not isinstance(content, bytes) or len(content) > MAX_CREATE_BYTES:
            raise ValueError("Content must be bytes within the 8 KiB approval limit.")
        try:
            content.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("Only strict UTF-8 text content is supported.") from exc
        if b"\x00" in content:
            raise ValueError("NUL/binary content is not supported.")
        if not isinstance(expected_parent_handle_identities, tuple) or not all(
            isinstance(item, str) and item for item in expected_parent_handle_identities
        ):
            raise ValueError("Expected parent handle identities must be a tuple of non-empty strings.")

        parent_parts, leaf_name = _parse_workspace_relative_path(relative_path)
        # Denying FILE_SHARE_DELETE on each renameable directory handle prevents
        # those directory objects from being renamed or removed during publication.
        with WindowsDirectoryChain.open_workspace_root(
            workspace_root,
            deny_delete_share=True,
        ) as parent:
            for component in parent_parts:
                parent.descend(component)
            if parent.identity_chain != expected_parent_handle_identities:
                raise WindowsNativeFilesystemError(
                    "The workspace parent identity chain changed after the create preview."
                )

            stage_name = _STAGE_PREFIX + secrets.token_hex(16)
            staged = WindowsStagedFile.create_relative(parent, stage_name)
            try:
                staged.write_all(content)
                staged.flush()
                before_publish_identity, before_publish_size, links = staged.inspect()
                if before_publish_size != len(content) or links != 1:
                    raise WindowsNativeFilesystemError(
                        "Staged file metadata does not match the exact approved content."
                    )
                staged_bytes = staged._read_exact(len(content))
                if staged_bytes != content:
                    raise WindowsNativeFilesystemError(
                        "Staged file read-back does not match the approved content."
                    )
                staged.publish_no_replace(parent, leaf_name)
                after_publish_identity, after_publish_size, after_links = staged.inspect()
                if (
                    after_publish_identity != before_publish_identity
                    or after_publish_size != len(content)
                    or after_links != 1
                ):
                    raise WindowsNativeFilesystemError(
                        "Published file identity or metadata changed during publication."
                    )
                _verify_published_name(parent, leaf_name, before_publish_identity)
                return WindowsCreateResult(
                    identity=before_publish_identity,
                    size_bytes=len(content),
                    sha256=hashlib.sha256(content).hexdigest(),
                )
            except BaseException as primary:
                try:
                    # Cleanup is by the exact stage/file HANDLE, never by a path.
                    # After publication this can only mark this operation's own
                    # file object for deletion, not an object substituted at the name.
                    staged.mark_delete()
                except OSError as cleanup_error:
                    raise WindowsNativeFilesystemError(
                        "Create failed and exact-handle cleanup also failed; manual recovery is required."
                    ) from primary
                raise primary
            finally:
                staged.close()
