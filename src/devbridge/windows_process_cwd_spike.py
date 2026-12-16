"""Pinned Windows workspace working-directory HANDLE chain spike.

This helper is not connected to MCP, approvals, or process launch. It holds every
directory HANDLE in a workspace-relative working-directory chain with delete
sharing denied, allowing a caller to bind the exact directory identity to approval.
"""
from __future__ import annotations

import ntpath
import os
import sys
from dataclasses import dataclass, field

from devbridge.windows_native_api import WindowsNativeFilesystemError, validate_component
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain


@dataclass(slots=True)
class WindowsWorkingDirectoryPin:
    """Own a held HANDLE chain for one canonical workspace-relative directory."""

    chain: WindowsDirectoryChain = field(repr=False)
    workspace_root: str
    relative_path: str
    absolute_path: str
    identity_chain: tuple[str, ...]
    _closed: bool = field(default=False, init=False, repr=False)

    @classmethod
    def open(
        cls,
        workspace_root: str | os.PathLike[str],
        relative_path: str = "",
    ) -> "WindowsWorkingDirectoryPin":
        if sys.platform != "win32":
            raise OSError("The Windows working-directory pin is available only on Windows.")
        root = os.fspath(workspace_root)
        if not isinstance(root, str) or not root:
            raise ValueError("A configured workspace root is required.")
        if not isinstance(relative_path, str):
            raise ValueError("The working-directory path must be a workspace-relative string.")
        if relative_path == "":
            components: tuple[str, ...] = ()
        else:
            if (
                relative_path.startswith(("\\", "/"))
                or "/" in relative_path
                or ":" in relative_path
                or relative_path.endswith("\\")
            ):
                raise ValueError("The working-directory path must be relative and use backslashes.")
            components = tuple(relative_path.split("\\"))
            if any(not item for item in components):
                raise ValueError("Empty working-directory components are forbidden.")
            for item in components:
                validate_component(item)

        chain = WindowsDirectoryChain.open_workspace_root(
            root,
            deny_delete_share=True,
        )
        try:
            for component in components:
                chain.descend(component)
            canonical_root = ntpath.normpath(root)
            absolute_path = ntpath.join(canonical_root, *components)
            return cls(
                chain=chain,
                workspace_root=canonical_root,
                relative_path=relative_path,
                absolute_path=absolute_path,
                identity_chain=chain.identity_chain,
            )
        except BaseException:
            chain.close()
            raise

    @property
    def closed(self) -> bool:
        return self._closed

    def assert_identity(self, expected: tuple[str, ...]) -> None:
        self._ensure_open()
        if self.identity_chain != expected:
            raise WindowsNativeFilesystemError(
                "The working-directory HANDLE identity chain changed after approval."
            )

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsNativeFilesystemError("Working-directory pin is already closed.")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.chain.close()

    def __enter__(self) -> "WindowsWorkingDirectoryPin":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
