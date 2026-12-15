"""Read-only directory listing operations with output boundaries."""

from __future__ import annotations

import logging
import os
import stat

from devbridge.errors import DomainError, ErrorCode
from devbridge.workspaces import WorkspaceRegistry

MAX_FILE_BYTES = 1_048_576
MAX_DIRECTORY_ENTRIES = 200
MAX_OUTPUT_CHARS = 1_200_000
logger = logging.getLogger(__name__)


class ReadOnlyWorkspaceFiles:
    def __init__(self, registry: WorkspaceRegistry) -> None:
        self._registry = registry

    def list_directory(self, workspace: str, relative_path: str = "") -> dict[str, object]:
        logger.info("workspace access decision=check operation=list_directory")
        try:
            directory = self._registry.resolve(workspace, relative_path, allow_root=True)
            info = directory.stat()
            if not stat.S_ISDIR(info.st_mode):
                raise DomainError(ErrorCode.INVALID_ARGUMENT, "Requested path is not a directory.")
            entries: list[dict[str, str | int]] = []
            truncated = False
            with os.scandir(directory) as iterator:
                for index, entry in enumerate(iterator):
                    if index >= MAX_DIRECTORY_ENTRIES:
                        truncated = True
                        break
                    try:
                        entry_info = entry.stat(follow_symlinks=False)
                        attrs = getattr(entry_info, "st_file_attributes", 0)
                        reparse = bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
                        if entry.is_symlink() or reparse:
                            entries.append({"name": entry.name, "type": "blocked_link"})
                        elif stat.S_ISDIR(entry_info.st_mode):
                            entries.append({"name": entry.name, "type": "directory"})
                        elif stat.S_ISREG(entry_info.st_mode):
                            entries.append({"name": entry.name, "type": "file", "size": entry_info.st_size})
                        else:
                            entries.append({"name": entry.name, "type": "unsupported"})
                    except OSError:
                        entries.append({"name": entry.name, "type": "unavailable"})
            entries.sort(key=lambda item: str(item["name"]).casefold())
            logger.info("workspace access decision=allow operation=list_directory")
            return {
                "workspace": workspace,
                "path": relative_path,
                "entries": entries,
                "truncated": truncated,
                "max_entries": MAX_DIRECTORY_ENTRIES,
            }
        except DomainError as exc:
            logger.warning("workspace access decision=deny operation=list_directory code=%s", exc.code.value)
            raise
        except OSError as exc:
            logger.warning("workspace access decision=error operation=list_directory")
            raise DomainError(ErrorCode.OPERATION_FAILED, "Directory could not be listed.") from exc
