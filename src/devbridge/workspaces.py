"""Validated, in-memory workspace registry for the local read-only phase."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from devbridge.errors import DomainError, ErrorCode


@dataclass(frozen=True, slots=True)
class Workspace:
    name: str
    root: Path
    enabled: bool = True


def _is_reparse_point(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _reject_link_or_reparse(path: Path) -> os.stat_result:
    try:
        info = path.lstat()
    except OSError as exc:
        raise DomainError(ErrorCode.NOT_FOUND, "Workspace path component does not exist or is inaccessible.") from exc
    if stat.S_ISLNK(info.st_mode) or _is_reparse_point(info):
        raise DomainError(ErrorCode.PERMISSION_DENIED, "Symbolic links and reparse points are not allowed.")
    return info


def validate_workspace_root(root: str | Path) -> Path:
    """Validate an existing absolute local directory without following links."""
    candidate = Path(root).expanduser()
    windows_form = PureWindowsPath(str(root))
    if not candidate.is_absolute():
        raise DomainError(ErrorCode.INVALID_ARGUMENT, "Workspace root must be an absolute path.")
    if windows_form.anchor.startswith("\\\\") or str(root).startswith(("\\\\", "//")):
        raise DomainError(ErrorCode.PERMISSION_DENIED, "UNC and network workspace roots are disabled.")

    current = Path(candidate.anchor)
    _reject_link_or_reparse(current)
    for part in candidate.parts[1:]:
        current = current / part
        info = _reject_link_or_reparse(current)
        if current != candidate and not stat.S_ISDIR(info.st_mode):
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "Workspace root contains a non-directory component.")

    info = _reject_link_or_reparse(candidate)
    if not stat.S_ISDIR(info.st_mode):
        raise DomainError(ErrorCode.INVALID_ARGUMENT, "Workspace root must be an existing directory.")
    return candidate.resolve(strict=True)


class WorkspaceRegistry:
    """Small immutable registry; configuration is the only registration source in Phase 1."""

    def __init__(self, workspaces: tuple[Workspace, ...] = ()) -> None:
        by_name: dict[str, Workspace] = {}
        for workspace in workspaces:
            if not workspace.name or workspace.name in by_name:
                raise DomainError(ErrorCode.INVALID_ARGUMENT, "Workspace names must be unique and non-empty.")
            if workspace.enabled:
                root = validate_workspace_root(workspace.root)
                by_name[workspace.name] = Workspace(workspace.name, root, True)
        self._workspaces = by_name

    def list_workspaces(self) -> list[dict[str, str]]:
        return [
            {"name": item.name, "root": str(item.root)}
            for item in sorted(self._workspaces.values(), key=lambda value: value.name.casefold())
        ]

    def get(self, name: str) -> Workspace:
        workspace = self._workspaces.get(name)
        if workspace is None:
            raise DomainError(ErrorCode.NOT_FOUND, "Workspace is not registered or is disabled.")
        return workspace

    def resolve(self, workspace_name: str, relative_path: str, *, allow_root: bool = False) -> Path:
        workspace = self.get(workspace_name)
        if not isinstance(relative_path, str) or "\x00" in relative_path:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "Path must be a valid relative string.")
        if "\\" in relative_path:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Backslash and alternate path separators are not accepted.")
        windows_path = PureWindowsPath(relative_path)
        posix_path = PurePosixPath(relative_path)
        if windows_path.is_absolute() or windows_path.drive or posix_path.is_absolute():
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Absolute paths are not allowed.")
        parts = posix_path.parts
        if any(":" in part or part.endswith((".", " ")) for part in parts):
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Windows alternate streams and ambiguous path names are not allowed.")
        if any(part in {"", ".", ".."} for part in parts):
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Path traversal and dot components are not allowed.")
        if not parts:
            if allow_root:
                return workspace.root
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A file path is required.")

        candidate = workspace.root
        for part in parts:
            candidate = candidate / part
            _reject_link_or_reparse(candidate)

        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(workspace.root)
        except (OSError, ValueError) as exc:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Path is outside the registered workspace or unavailable.") from exc
        return resolved
