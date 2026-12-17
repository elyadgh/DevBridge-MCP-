"""Full Windows handle-relative workspace-root resolver.

This module resolves a configured local NTFS workspace path from the volume root.
Every directory component is opened relative to the previously held directory handle.
It is read-only unless a caller explicitly requests non-delete-sharing directory
anchors for a short, bounded operation. It is not connected to MCP mutations.
"""
from __future__ import annotations

import ctypes
import ntpath
import os
import sys
from dataclasses import dataclass, field
from typing import Final

from devbridge.windows_native_fs_spike import WindowsDirectoryHandle
from devbridge.windows_native_api import WindowsNativeFilesystemError, validate_component, windows_api

DRIVE_FIXED: Final = 3
SUPPORTED_FILESYSTEM: Final = "NTFS"


@dataclass(frozen=True, slots=True)
class WindowsVolumeProfile:
    drive_root: str
    drive_type: int
    filesystem: str


def _inspect_volume(drive_root: str) -> WindowsVolumeProfile:
    if sys.platform != "win32":
        raise OSError("The Windows handle-relative resolver is available only on Windows.")

    kernel32, _ = windows_api()

    drive_type = int(kernel32.GetDriveTypeW(drive_root))
    if drive_type != DRIVE_FIXED:
        raise WindowsNativeFilesystemError(
            "Only local fixed volumes are supported; network and removable volumes are denied."
        )

    filesystem_buffer = ctypes.create_unicode_buffer(64)
    serial = ctypes.c_uint()
    max_component = ctypes.c_uint()
    flags = ctypes.c_uint()
    ok = kernel32.GetVolumeInformationW(
        drive_root,
        None,
        0,
        ctypes.byref(serial),
        ctypes.byref(max_component),
        ctypes.byref(flags),
        filesystem_buffer,
        len(filesystem_buffer),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    filesystem = filesystem_buffer.value.upper()
    if filesystem != SUPPORTED_FILESYSTEM:
        raise WindowsNativeFilesystemError(
            f"Unsupported filesystem {filesystem!r}; only local NTFS is enabled."
        )
    return WindowsVolumeProfile(drive_root, drive_type, filesystem)


def _parse_absolute_local_path(path: str | os.PathLike[str]) -> tuple[str, tuple[str, ...]]:
    raw = os.fspath(path)
    if (
        not isinstance(raw, str)
        or not raw
        or raw.startswith(("\\\\", "//", "\\\\?\\", "\\\\.\\"))
        or "/" in raw
    ):
        raise ValueError("Workspace root must be a plain absolute local-drive path.")

    drive, tail = ntpath.splitdrive(raw)
    if len(drive) != 2 or drive[1] != ":" or not tail.startswith("\\"):
        raise ValueError("Drive-relative, UNC and device paths are forbidden.")

    if tail.endswith("\\"):
        tail = tail[:-1]
    if tail == "\\" or tail == "":
        return drive.upper() + "\\", ()

    components = tuple(tail[1:].split("\\"))
    if any(not part for part in components):
        raise ValueError("Empty path components are forbidden.")
    for component in components:
        validate_component(component)
    return drive.upper() + "\\", components


@dataclass(slots=True)
class WindowsDirectoryChain:
    """Owns every directory handle from the volume root through the resolved path."""

    volume: WindowsVolumeProfile
    _handles: list[WindowsDirectoryHandle] = field(repr=False)
    list_access: bool = False
    deny_delete_share: bool = False
    deny_write_share: bool = False
    _closed: bool = field(default=False, init=False, repr=False)

    @classmethod
    def open_workspace_root(
        cls,
        path: str | os.PathLike[str],
        *,
        list_access: bool = False,
        deny_delete_share: bool = False,
        deny_write_share: bool = False,
    ) -> "WindowsDirectoryChain":
        drive_root, components = _parse_absolute_local_path(path)
        volume = _inspect_volume(drive_root)
        handles: list[WindowsDirectoryHandle] = []
        try:
            # The volume-root handle is an anchor, not a renameable workspace path.
            current = WindowsDirectoryHandle.open_root(drive_root, list_access=list_access)
            handles.append(current)
            expected_volume = current.identity.volume_serial
            for component in components:
                child = current.open_child_directory(
                    component,
                    list_access=list_access,
                    deny_delete_share=deny_delete_share,
                    deny_write_share=deny_write_share,
                )
                try:
                    if child.identity.volume_serial != expected_volume:
                        raise WindowsNativeFilesystemError(
                            "A path component crossed onto a different volume."
                        )
                except BaseException:
                    try:
                        child.close()
                    except OSError:
                        pass
                    raise
                handles.append(child)
                current = child
            return cls(
                volume=volume,
                _handles=handles,
                list_access=list_access,
                deny_delete_share=deny_delete_share,
                deny_write_share=deny_write_share,
            )
        except BaseException:
            for handle in reversed(handles):
                try:
                    handle.close()
                except OSError:
                    pass
            raise

    @property
    def identity(self):
        self._ensure_open()
        return self._handles[-1].identity

    @property
    def depth(self) -> int:
        self._ensure_open()
        return len(self._handles) - 1

    @property
    def identity_chain(self) -> tuple[str, ...]:
        """Return stable volume/file-ID tokens for every held directory handle."""
        self._ensure_open()
        return tuple(
            f"{handle.identity.volume_serial:016x}:{handle.identity.file_id.hex()}"
            for handle in self._handles
        )

    @property
    def closed(self) -> bool:
        return self._closed

    def descend(self, component: str) -> None:
        """Resolve one additional directory while retaining the entire handle chain."""
        self._ensure_open()
        validate_component(component)
        child = self._handles[-1].open_child_directory(
            component,
            list_access=self.list_access,
            deny_delete_share=self.deny_delete_share,
            deny_write_share=self.deny_write_share,
        )
        try:
            if child.identity.volume_serial != self._handles[0].identity.volume_serial:
                raise WindowsNativeFilesystemError(
                    "A path component crossed onto a different volume."
                )
        except BaseException:
            try:
                child.close()
            except OSError:
                pass
            raise
        self._handles.append(child)

    def ascend(self) -> None:
        """Close and remove the most recently descended directory handle.

        The volume-root anchor is retained and cannot be removed. This supports
        bounded depth-first traversal while keeping every active parent HANDLE
        alive and avoiding path-based reopening of ancestors.
        """
        self._ensure_open()
        if len(self._handles) <= 1:
            raise WindowsNativeFilesystemError("Cannot ascend above the volume-root handle.")
        child = self._handles[-1]
        child.close()
        self._handles.pop()

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsNativeFilesystemError("Directory chain is already closed.")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        first_error: OSError | None = None
        for handle in reversed(self._handles):
            try:
                handle.close()
            except OSError as exc:
                first_error = first_error or exc
        self._handles.clear()
        if first_error is not None:
            raise first_error

    def __enter__(self) -> "WindowsDirectoryChain":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
