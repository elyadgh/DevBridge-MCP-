"""Isolated Windows handle-relative replace protocol spike.

This is NOT connected to MCP, approvals, journals, or workspace policy.
It demonstrates a two-rename backup-then-publish sequence on local NTFS.
The target name is intentionally absent between the two renames.
Backups are preserved; this module never deletes them.
"""
from __future__ import annotations

import ctypes
import hashlib
import secrets
import sys
from dataclasses import dataclass

from devbridge.windows_native_api import (
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
    FILE_READ_DATA,
    FILE_SHARE_READ,
    FILE_SYNCHRONOUS_IO_NONALERT,
    SYNCHRONIZE,
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_STANDARD,
    FILE_ATTRIBUTE_REPARSE_POINT,
    STATUS_END_OF_FILE,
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
from devbridge.windows_native_fs_create import (
    DELETE,
    MAX_CREATE_BYTES,
    WindowsStagedFile,
    _relative_object_attributes,
)
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.replace_journal import MAX_REPLACE_BYTES

FILE_INFO_CLASS_RENAME = 10
_STAGE_PREFIX = ".__devbridge_replace_stage__"
_BACKUP_PREFIX = ".__devbridge_replace_backup__"


@dataclass(frozen=True, slots=True)
class WindowsReplaceSpikeResult:
    target_name: str
    backup_name: str
    original_identity: WindowsFileIdentity
    replacement_identity: WindowsFileIdentity
    original_sha256: str
    replacement_sha256: str


class WindowsReplaceTarget:
    """Owns an existing regular file HANDLE with DELETE access and no write sharing."""

    __slots__ = ("_handle", "_closed")

    def __init__(self, handle: int) -> None:
        self._handle = int(handle)
        self._closed = False

    @classmethod
    def open_relative(
        cls, parent: WindowsDirectoryChain, component: str
    ) -> "WindowsReplaceTarget":
        if sys.platform != "win32":
            raise OSError("The replace spike is available only on Windows.")
        parent._ensure_open()
        validate_component(component)
        name_buffer, name, attributes = _relative_object_attributes(
            parent._handles[-1]._handle, component
        )
        _, ntdll = windows_api()
        status_block = IoStatusBlock()
        handle = ctypes.c_void_p()
        desired_access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE
        status = ntdll.NtCreateFile(
            ctypes.byref(handle),
            desired_access,
            ctypes.byref(attributes),
            ctypes.byref(status_block),
            None,
            0,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | 0x40,
            None,
            0,
        )
        if status < 0 or not handle.value:
            raise WindowsNativeFilesystemError(
                f"Handle-relative replace-target open failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        result = cls(int(handle.value))
        try:
            result.inspect()
        except BaseException:
            result.close()
            raise
        return result

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsNativeFilesystemError("Replace target HANDLE is closed.")

    def inspect(self) -> tuple[WindowsFileIdentity, int, int]:
        self._ensure_open()
        attrs = query_handle_info(
            self._handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo
        )
        standard = query_handle_info(
            self._handle, FILE_INFO_CLASS_STANDARD, FileStandardInfo
        )
        identity = file_identity(self._handle)
        if attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise WindowsNativeFilesystemError("Replace target is a reparse point.")
        if standard.Directory or standard.DeletePending:
            raise WindowsNativeFilesystemError("Replace target is not a stable regular file.")
        if int(standard.NumberOfLinks) != 1:
            raise WindowsNativeFilesystemError("Hard-linked replace targets are unsupported.")
        size = int(standard.EndOfFile)
        if size < 0 or size > MAX_REPLACE_BYTES:
            raise WindowsNativeFilesystemError("Replace target exceeds the 1 MiB limit.")
        return identity, size, int(standard.NumberOfLinks)

    def read_bytes(self) -> bytes:
        self._ensure_open()
        identity_before, size_before, _ = self.inspect()
        _, ntdll = windows_api()
        chunks: list[bytes] = []
        offset = 0
        while offset < size_before:
            requested = min(64 * 1024, size_before - offset)
            buffer = ctypes.create_string_buffer(requested)
            status_block = IoStatusBlock()
            byte_offset = ctypes.c_longlong(offset)
            status = ntdll.NtReadFile(
                ctypes.c_void_p(self._handle), None, None, None,
                ctypes.byref(status_block), buffer, requested,
                ctypes.byref(byte_offset), None,
            )
            if status == STATUS_END_OF_FILE:
                break
            if status < 0:
                raise WindowsNativeFilesystemError(
                    f"Replace-target read failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
                )
            count = int(status_block.Information)
            if count <= 0 or count > requested:
                raise WindowsNativeFilesystemError("Replace-target read made invalid progress.")
            chunks.append(ctypes.string_at(buffer, count))
            offset += count
        data = b"".join(chunks)
        identity_after, size_after, _ = self.inspect()
        if len(data) != size_before or identity_after != identity_before or size_after != size_before:
            raise WindowsNativeFilesystemError("Replace target changed during same-HANDLE read.")
        return data

    def rename_no_replace(self, parent: WindowsDirectoryChain, new_name: str) -> None:
        """Rename this exact file HANDLE to a name relative to parent, refusing collisions."""
        self._ensure_open()
        parent._ensure_open()
        validate_component(new_name)
        filename = new_name.encode("utf-16-le", errors="strict")
        pointer_size = ctypes.sizeof(ctypes.c_void_p)
        root_offset = (1 + pointer_size - 1) // pointer_size * pointer_size
        length_offset = root_offset + pointer_size
        name_offset = length_offset + ctypes.sizeof(ctypes.c_ulong)
        total_size = name_offset + len(filename)
        info = ctypes.create_string_buffer(total_size)
        ctypes.c_ubyte.from_buffer(info, 0).value = 0  # ReplaceIfExists = FALSE
        ctypes.cast(
            ctypes.addressof(info) + root_offset,
            ctypes.POINTER(ctypes.c_void_p),
        ).contents.value = parent._handles[-1]._handle
        ctypes.c_uint32.from_buffer(info, length_offset).value = len(filename)
        ctypes.memmove(ctypes.addressof(info) + name_offset, filename, len(filename))
        _, ntdll = windows_api()
        status_block = IoStatusBlock()
        status = ntdll.NtSetInformationFile(
            ctypes.c_void_p(self._handle),
            ctypes.byref(status_block),
            ctypes.cast(info, ctypes.c_void_p),
            total_size,
            FILE_INFO_CLASS_RENAME,
        )
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"Handle-relative no-replace rename failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )

    def close(self) -> None:
        if self._closed:
            return
        kernel32, _ = windows_api()
        handle, self._handle = self._handle, 0
        self._closed = True
        if not kernel32.CloseHandle(ctypes.c_void_p(handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self) -> "WindowsReplaceTarget":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def replace_with_backup_spike(
    parent: WindowsDirectoryChain,
    target_name: str,
    new_content: bytes,
    *,
    stage_name: str | None = None,
    backup_name: str | None = None,
    stop_after_backup: bool = False,
) -> WindowsReplaceSpikeResult:
    """Run the two-rename experiment and retain the old file under a backup name.

    stop_after_backup simulates process loss after preserving the original but
    before publishing the replacement. In that state target_name is absent;
    the stage and backup must both remain for explicit recovery.
    """
    if sys.platform != "win32":
        raise OSError("The replace spike is available only on Windows.")
    parent._ensure_open()
    validate_component(target_name)
    if not isinstance(new_content, bytes) or len(new_content) > MAX_CREATE_BYTES:
        raise ValueError("Replacement bytes must fit the 8 KiB spike limit.")
    stage_name = stage_name or (_STAGE_PREFIX + secrets.token_hex(16))
    backup_name = backup_name or (_BACKUP_PREFIX + secrets.token_hex(16))
    validate_component(stage_name)
    validate_component(backup_name)
    if len({target_name, stage_name, backup_name}) != 3:
        raise ValueError("Target, stage and backup names must be distinct.")

    with WindowsReplaceTarget.open_relative(parent, target_name) as original:
        original_identity, _, _ = original.inspect()
        old_bytes = original.read_bytes()
        old_digest = hashlib.sha256(old_bytes).hexdigest()

        with WindowsStagedFile.create_relative(parent, stage_name) as staged:
            staged.write_all(new_content)
            staged.flush()
            staged_identity, staged_size, links = staged.inspect()
            if links != 1 or staged_size != len(new_content):
                raise WindowsNativeFilesystemError("Staged replacement metadata did not verify.")
            readback = staged._read_exact(staged_size)
            new_digest = hashlib.sha256(new_content).hexdigest()
            if readback != new_content or hashlib.sha256(readback).hexdigest() != new_digest:
                raise WindowsNativeFilesystemError("Staged replacement read-back did not match.")

            # First rename: the original remains open by its exact HANDLE and is
            # moved to a fresh backup name. This deliberately creates a name gap.
            original.rename_no_replace(parent, backup_name)
            if stop_after_backup:
                raise RuntimeError(
                    "Simulated interruption after backup preservation; target name is absent."
                )

            # Second rename: publish the staged HANDLE only if target_name is still absent.
            staged.publish_no_replace(parent, target_name)

        # Reopen the target relative to the same held parent and verify its identity.
        with WindowsReplaceTarget.open_relative(parent, target_name) as published:
            published_identity, _, _ = published.inspect()
            published_bytes = published.read_bytes()
        if published_identity != staged_identity or published_bytes != new_content:
            raise WindowsNativeFilesystemError("Published target identity/content did not verify.")

        # The backup is intentionally retained; verify the old handle still owns
        # the exact original object and content after its rename.
        backup_identity, _, _ = original.inspect()
        backup_bytes = original.read_bytes()
        if backup_identity != original_identity or backup_bytes != old_bytes:
            raise WindowsNativeFilesystemError("Preserved backup identity/content did not verify.")

        return WindowsReplaceSpikeResult(
            target_name=target_name,
            backup_name=backup_name,
            original_identity=original_identity,
            replacement_identity=staged_identity,
            original_sha256=old_digest,
            replacement_sha256=new_digest,
        )
