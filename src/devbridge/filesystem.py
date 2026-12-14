"""Read-only filesystem operations with workspace and output boundaries."""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path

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

    def read_text_file(self, workspace: str, relative_path: str) -> dict[str, object]:
        logger.info("workspace access decision=check operation=read_text_file")
        try:
            target = self._registry.resolve(workspace, relative_path)
            before = target.stat()
            if not stat.S_ISREG(before.st_mode):
                raise DomainError(ErrorCode.INVALID_ARGUMENT, "Requested path is not a regular file.")
            if before.st_size > MAX_FILE_BYTES:
                raise DomainError(ErrorCode.RESOURCE_LIMIT, f"File exceeds the {MAX_FILE_BYTES}-byte read limit.")

            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(target, flags)
            try:
                opened = os.fstat(descriptor)
                current = target.stat(follow_symlinks=False)
                current_attributes = getattr(current, "st_file_attributes", 0)
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or stat.S_ISLNK(current.st_mode)
                    or bool(current_attributes & reparse_flag)
                ):
                    raise DomainError(ErrorCode.PERMISSION_DENIED, "File changed to an unsafe filesystem object.")
                if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
                    raise DomainError(ErrorCode.RESOURCE_CONFLICT, "File changed while it was being opened.")
                if opened.st_size > MAX_FILE_BYTES:
                    raise DomainError(ErrorCode.RESOURCE_LIMIT, f"File exceeds the {MAX_FILE_BYTES}-byte read limit.")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(descriptor, min(65536, MAX_FILE_BYTES + 1 - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > MAX_FILE_BYTES:
                        raise DomainError(ErrorCode.RESOURCE_LIMIT, f"File exceeds the {MAX_FILE_BYTES}-byte read limit.")
                raw = b"".join(chunks)
            finally:
                os.close(descriptor)

            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise DomainError(ErrorCode.INVALID_ARGUMENT, "File is not valid UTF-8 text.") from exc
            if "\x00" in content:
                raise DomainError(ErrorCode.INVALID_ARGUMENT, "Binary content is not supported by the text reader.")
            if len(content) > MAX_OUTPUT_CHARS:
                raise DomainError(ErrorCode.RESOURCE_LIMIT, "Decoded file content exceeds the output limit.")
            logger.info("workspace access decision=allow operation=read_text_file bytes=%d", len(raw))
            return {
                "workspace": workspace,
                "path": relative_path,
                "size_bytes": len(raw),
                "content": content,
            }
        except DomainError as exc:
            logger.warning("workspace access decision=deny operation=read_text_file code=%s", exc.code.value)
            raise
        except OSError as exc:
            logger.warning("workspace access decision=error operation=read_text_file")
            raise DomainError(ErrorCode.OPERATION_FAILED, "File could not be read safely.") from exc
