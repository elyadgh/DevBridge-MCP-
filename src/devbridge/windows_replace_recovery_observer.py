"""Windows HANDLE-based observer for replacement recovery.

This module opens target/stage/backup names relative to one held parent directory
HANDLE. It never mutates the namespace. Returned snapshots retain the file HANDLEs
so a future reviewed executor can revalidate and act on the exact observed objects.
"""
from __future__ import annotations

import ctypes
import hashlib
import sys
from dataclasses import dataclass, field

from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import MAX_REPLACE_BYTES, ReplaceTransaction
from devbridge.replace_recovery import (
    ObservationCompleteness,
    ReplaceFileObservation,
)
from devbridge.windows_native_api import (
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_STANDARD,
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
    FILE_READ_DATA,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    FILE_SHARE_DELETE,
    FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_ATTRIBUTE_REPARSE_POINT,
    STATUS_END_OF_FILE,
    STATUS_OBJECT_NAME_NOT_FOUND,
    SYNCHRONIZE,
    FileAttributeTagInfo,
    FileStandardInfo,
    IoStatusBlock,
    WindowsNativeFilesystemError,
    file_identity,
    query_handle_info,
    validate_component,
    windows_api,
)
from devbridge.windows_native_fs_create import DELETE, _relative_object_attributes
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain

FILE_INFO_CLASS_DISPOSITION = 4
FILE_INFO_CLASS_RENAME = 10

class WindowsReplaceObservationError(RuntimeError):
    """The replacement namespace could not be observed completely and safely."""


@dataclass(slots=True)
class WindowsObservedReplaceFile:
    """One open file HANDLE plus the immutable observation derived from that HANDLE."""

    name: str
    handle: int
    observation: ReplaceFileObservation
    _closed: bool = field(default=False, init=False, repr=False)

    def mark_delete(self) -> None:
        """Mark only the object represented by this exact DELETE-capable HANDLE."""
        if self._closed:
            raise WindowsReplaceObservationError("Observed file HANDLE is closed.")
        kernel32, _ = windows_api()
        disposition = ctypes.c_ubyte(1)
        if not kernel32.SetFileInformationByHandle(
            ctypes.c_void_p(self.handle),
            FILE_INFO_CLASS_DISPOSITION,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

    def rename_no_replace(self, parent: WindowsDirectoryChain, new_name: str) -> None:
        """Rename this exact file HANDLE relative to a held parent; never replace a name."""
        if self._closed:
            raise WindowsReplaceObservationError("Observed file HANDLE is closed.")
        parent._ensure_open()
        if parent.identity.volume_serial != self.observation.identity.volume_serial:
            raise WindowsReplaceObservationError("Recovery rename cannot cross volumes.")
        from devbridge.windows_native_api import IoStatusBlock
        validate_component(new_name)
        filename = new_name.encode("utf-16-le", errors="strict")
        pointer_size = ctypes.sizeof(ctypes.c_void_p)
        root_offset = (1 + pointer_size - 1) // pointer_size * pointer_size
        length_offset = root_offset + pointer_size
        name_offset = length_offset + ctypes.sizeof(ctypes.c_ulong)
        total_size = name_offset + len(filename)
        info = ctypes.create_string_buffer(total_size)
        ctypes.c_ubyte.from_buffer(info, 0).value = 0
        ctypes.cast(
            ctypes.addressof(info) + root_offset,
            ctypes.POINTER(ctypes.c_void_p),
        ).contents.value = parent._handles[-1]._handle
        ctypes.c_uint32.from_buffer(info, length_offset).value = len(filename)
        ctypes.memmove(ctypes.addressof(info) + name_offset, filename, len(filename))
        _, ntdll = windows_api()
        io_status = IoStatusBlock()
        status = ntdll.NtSetInformationFile(
            ctypes.c_void_p(self.handle),
            ctypes.byref(io_status),
            ctypes.cast(info, ctypes.c_void_p),
            total_size,
            FILE_INFO_CLASS_RENAME,
        )
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"Recovery no-replace rename failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        self.name = new_name

    def close(self) -> None:
        if self._closed:
            return
        kernel32, _ = windows_api()
        handle, self.handle = self.handle, 0
        self._closed = True
        if not kernel32.CloseHandle(ctypes.c_void_p(handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self) -> "WindowsObservedReplaceFile":
        if self._closed:
            raise WindowsReplaceObservationError("Observed file HANDLE is closed.")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


@dataclass(slots=True)
class WindowsReplaceRecoverySnapshot:
    """A handle-pinned namespace observation; close releases all observed file handles."""

    parent_identity_chain: tuple[str, ...]
    completeness: ObservationCompleteness
    target_file: WindowsObservedReplaceFile | None
    stage_file: WindowsObservedReplaceFile | None
    backup_file: WindowsObservedReplaceFile | None
    error: str | None = None
    _closed: bool = field(default=False, init=False, repr=False)

    @property
    def target(self) -> ReplaceFileObservation | None:
        return self.target_file.observation if self.target_file is not None else None

    @property
    def stage(self) -> ReplaceFileObservation | None:
        return self.stage_file.observation if self.stage_file is not None else None

    @property
    def backup(self) -> ReplaceFileObservation | None:
        return self.backup_file.observation if self.backup_file is not None else None

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        first_error: OSError | None = None
        for item in (self.backup_file, self.stage_file, self.target_file):
            if item is None:
                continue
            try:
                item.close()
            except OSError as exc:
                first_error = first_error or exc
        if first_error is not None:
            raise first_error

    def __enter__(self) -> "WindowsReplaceRecoverySnapshot":
        if self._closed:
            raise WindowsReplaceObservationError("Recovery snapshot is closed.")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def _open_relative_optional(
    parent: WindowsDirectoryChain,
    component: str,
    *,
    access: int,
    share: int,
) -> tuple[int | None, int]:
    """Return (HANDLE, NTSTATUS); only NAME_NOT_FOUND is a confirmed absence."""
    parent._ensure_open()
    name_buffer, _name, attributes = _relative_object_attributes(
        parent._handles[-1]._handle, component
    )
    _kernel32, ntdll = windows_api()
    io_status = IoStatusBlock()
    handle = ctypes.c_void_p()
    status = ntdll.NtCreateFile(
        ctypes.byref(handle),
        access,
        ctypes.byref(attributes),
        ctypes.byref(io_status),
        None,
        0,
        share,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        None,
        0,
    )
    if status == STATUS_OBJECT_NAME_NOT_FOUND:
        return None, status
    if status < 0 or not handle.value:
        if handle.value:
            kernel32, _ = windows_api()
            kernel32.CloseHandle(handle)
        return None, status
    return int(handle.value), status


def _read_exact_bounded(handle: int, expected_size: int) -> bytes:
    if expected_size < 0 or expected_size > MAX_REPLACE_BYTES:
        raise WindowsReplaceObservationError("File size is outside the replacement recovery limit.")
    _kernel32, ntdll = windows_api()
    chunks: list[bytes] = []
    offset = 0
    while offset < expected_size:
        requested = min(64 * 1024, expected_size - offset)
        buffer = ctypes.create_string_buffer(requested)
        io_status = IoStatusBlock()
        byte_offset = ctypes.c_longlong(offset)
        status = ntdll.NtReadFile(
            ctypes.c_void_p(handle), None, None, None,
            ctypes.byref(io_status), buffer, requested,
            ctypes.byref(byte_offset), None,
        )
        if status == STATUS_END_OF_FILE:
            break
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"Recovery observation read failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        count = int(io_status.Information)
        if count <= 0 or count > requested:
            raise WindowsReplaceObservationError("Recovery observation read made invalid progress.")
        chunks.append(ctypes.string_at(buffer, count))
        offset += count
    data = b"".join(chunks)
    if len(data) != expected_size:
        raise WindowsReplaceObservationError("Recovery observation read was shorter than the recorded file size.")
    return data


def _observe_open_handle(name: str, handle: int) -> WindowsObservedReplaceFile:
    try:
        attrs_before = query_handle_info(
            handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo
        )
        standard_before = query_handle_info(
            handle, FILE_INFO_CLASS_STANDARD, FileStandardInfo
        )
        native_identity_before = file_identity(handle)
        identity = CreateFileIdentity(
            native_identity_before.volume_serial,
            native_identity_before.file_id.hex(),
        )
        is_reparse = bool(attrs_before.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        is_directory = bool(standard_before.Directory)
        is_delete_pending = bool(standard_before.DeletePending)
        links = int(standard_before.NumberOfLinks)
        size = int(standard_before.EndOfFile)

        digest = None
        content_size = None
        if not is_reparse and not is_directory and not is_delete_pending and links == 1:
            if 0 <= size <= MAX_REPLACE_BYTES:
                data = _read_exact_bounded(handle, size)
                attrs_after = query_handle_info(
                    handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo
                )
                standard_after = query_handle_info(
                    handle, FILE_INFO_CLASS_STANDARD, FileStandardInfo
                )
                native_identity_after = file_identity(handle)
                if (
                    native_identity_after != native_identity_before
                    or int(standard_after.EndOfFile) != size
                    or int(standard_after.NumberOfLinks) != links
                    or bool(standard_after.DeletePending) != is_delete_pending
                    or bool(standard_after.Directory) != is_directory
                    or bool(attrs_after.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != is_reparse
                ):
                    raise WindowsReplaceObservationError("File metadata changed during HANDLE-based observation.")
                digest = hashlib.sha256(data).hexdigest()
                content_size = len(data)

        observation = ReplaceFileObservation(
            identity=identity,
            link_count=links,
            reparse_point=is_reparse,
            directory=is_directory,
            delete_pending=is_delete_pending,
            content_sha256=digest,
            content_size_bytes=content_size,
        )
        return WindowsObservedReplaceFile(name, handle, observation)
    except BaseException:
        kernel32, _ = windows_api()
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        raise


def observe_replace_namespace(
    parent: WindowsDirectoryChain,
    record: ReplaceTransaction,
) -> WindowsReplaceRecoverySnapshot:
    """Observe target/stage/backup relative to a held parent and retain their HANDLEs.

    Each present file is opened with DELETE access and without write/delete sharing:
    this pins that exact object/name while the snapshot remains open. Missing names
    are checked a second time; any newly appeared object makes the snapshot INCOMPLETE.
    A later executor must still use no-replace semantics for absent destination names.
    """
    if sys.platform != "win32":
        raise OSError("Windows replacement recovery observation is available only on Windows.")
    if not isinstance(record, ReplaceTransaction):
        raise TypeError("record must be a validated ReplaceTransaction.")
    parent._ensure_open()
    parent_chain = parent.identity_chain

    opened: dict[str, WindowsObservedReplaceFile | None] = {
        "target": None, "stage": None, "backup": None,
    }
    components = {
        "target": record.target_name,
        "stage": record.stage_name,
        "backup": record.backup_name,
    }
    access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE
    try:
        for key, component in components.items():
            handle, status = _open_relative_optional(
                parent,
                component,
                access=access,
                share=FILE_SHARE_READ,
            )
            if status == STATUS_OBJECT_NAME_NOT_FOUND:
                opened[key] = None
                continue
            if handle is None:
                raise WindowsReplaceObservationError(
                    f"{key} could not be observed; NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
                )
            opened[key] = _observe_open_handle(component, handle)

        # Recheck every initially absent name. Existing observed objects are pinned
        # by their HANDLEs and deny new delete sharing, so their names cannot be moved.
        for key, component in components.items():
            if opened[key] is not None:
                continue
            handle, status = _open_relative_optional(
                parent,
                component,
                access=FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                share=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            )
            if status == STATUS_OBJECT_NAME_NOT_FOUND:
                continue
            if handle is not None:
                kernel32, _ = windows_api()
                kernel32.CloseHandle(ctypes.c_void_p(handle))
            raise WindowsReplaceObservationError(
                f"{key} absence changed or could not be confirmed; NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )

        return WindowsReplaceRecoverySnapshot(
            parent_identity_chain=parent_chain,
            completeness=ObservationCompleteness.COMPLETE,
            target_file=opened["target"],
            stage_file=opened["stage"],
            backup_file=opened["backup"],
        )
    except Exception as exc:
        for item in (opened["backup"], opened["stage"], opened["target"]):
            if item is not None:
                try:
                    item.close()
                except OSError:
                    pass
        return WindowsReplaceRecoverySnapshot(
            parent_identity_chain=parent_chain,
            completeness=ObservationCompleteness.INCOMPLETE,
            target_file=None,
            stage_file=None,
            backup_file=None,
            error=f"{type(exc).__name__}: {exc}",
        )
