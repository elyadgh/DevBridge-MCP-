"""Trusted, bounded previews for future text-file approval requests.

This module performs inspection and preview generation only. It never writes files,
opens approval UI, or registers MCP tools.
"""
from __future__ import annotations

import difflib
import hashlib
import json
from dataclasses import dataclass

from devbridge.approvals import canonicalize_arguments
from devbridge.errors import DomainError, ErrorCode
from devbridge.resource_fingerprint import ResourceFingerprintService

# The approval IPC payload JSON-escapes displayed strings. These conservative limits
# keep both exact arguments and the complete preview within the existing 128 KiB frame.
MAX_APPROVAL_CONTENT_BYTES = 8 * 1024
MAX_PREVIEW_CHARS = 8 * 1024


@dataclass(frozen=True, slots=True)
class PreparedFileOperation:
    """Server-generated, immutable approval material for one create/replace preview."""

    workspace: str
    operation: str
    relative_path: str
    resource_fingerprint: str
    policy_version: str
    arguments_json: str
    presentation_target: str
    presentation_effect: str
    presentation_preview: str
    presentation_impact: str
    parent_handle_identities: tuple[str, ...] = ()

    def approval_arguments(self) -> dict[str, object]:
        """Return a fresh JSON object so callers cannot mutate stored preview binding."""
        value = json.loads(self.arguments_json)
        if not isinstance(value, dict):
            raise RuntimeError("Prepared operation arguments are corrupt.")
        return value


class FilePreviewService:
    """Generate create/replace previews and fingerprints from trusted local state."""

    def __init__(self, fingerprints: ResourceFingerprintService) -> None:
        self._fingerprints = fingerprints

    @staticmethod
    def _validate_new_content(content: str) -> bytes:
        if not isinstance(content, str):
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "Proposed content must be a UTF-8 string.")
        if "\x00" in content:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "Binary/NUL content is not supported.")
        encoded = content.encode("utf-8")
        if len(encoded) > MAX_APPROVAL_CONTENT_BYTES:
            raise DomainError(
                ErrorCode.RESOURCE_LIMIT,
                f"Proposed content exceeds the {MAX_APPROVAL_CONTENT_BYTES}-byte approval preview limit.",
            )
        return encoded

    @staticmethod
    def _diff(old: str, new: str, path: str) -> str:
        lines = difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=f"a/{path}" if old else "/dev/null",
            tofile=f"b/{path}",
            lineterm="\n",
        )
        preview = "".join(lines)
        if len(preview) > MAX_PREVIEW_CHARS:
            raise DomainError(ErrorCode.RESOURCE_LIMIT, "Preview exceeds the trusted UI display limit.")
        return preview

    def prepare_create(
        self,
        workspace: str,
        relative_path: str,
        content: str,
        *,
        policy_version: str,
    ) -> PreparedFileOperation:
        encoded = self._validate_new_content(content)
        snapshot = self._fingerprints.inspect_file(
            workspace,
            relative_path,
            policy_version=policy_version,
            allow_missing=True,
        )
        if snapshot.exists:
            raise DomainError(ErrorCode.RESOURCE_CONFLICT, "Create preview refused because the target already exists.")
        arguments: dict[str, object] = {
            "path": snapshot.relative_path,
            "content": content,
            "expected_parent_handle_identities": list(snapshot.parent_handle_identities),
        }
        return PreparedFileOperation(
            workspace=workspace,
            operation="file.create",
            relative_path=snapshot.relative_path,
            resource_fingerprint=snapshot.fingerprint,
            policy_version=policy_version,
            arguments_json=canonicalize_arguments(arguments),
            presentation_target=f"{workspace}/{snapshot.relative_path}",
            presentation_effect="Creates one new UTF-8 text file. Existing files are never overwritten.",
            presentation_preview=self._diff("", content, snapshot.relative_path),
            presentation_impact=f"Creates one file containing {len(encoded)} UTF-8 bytes. No other path is changed.",
            parent_handle_identities=snapshot.parent_handle_identities,
        )

    def prepare_replace(
        self,
        workspace: str,
        relative_path: str,
        content: str,
        *,
        policy_version: str,
    ) -> PreparedFileOperation:
        encoded = self._validate_new_content(content)
        snapshot = self._fingerprints.inspect_file(
            workspace,
            relative_path,
            policy_version=policy_version,
            allow_missing=False,
        )
        assert snapshot.content is not None
        new_hash = hashlib.sha256(encoded).hexdigest()
        arguments: dict[str, object] = {
            "path": snapshot.relative_path,
            "content": content,
            "expected_old_sha256": snapshot.content_sha256,
            "expected_old_size_bytes": snapshot.size_bytes,
            "expected_original_handle_identity": snapshot.target_handle_identity,
            "expected_parent_handle_identities": list(snapshot.parent_handle_identities),
        }
        return PreparedFileOperation(
            workspace=workspace,
            operation="file.replace",
            relative_path=snapshot.relative_path,
            resource_fingerprint=snapshot.fingerprint,
            policy_version=policy_version,
            arguments_json=canonicalize_arguments(arguments),
            presentation_target=f"{workspace}/{snapshot.relative_path}",
            presentation_effect="Replaces the contents of one existing UTF-8 text file.",
            presentation_preview=self._diff(snapshot.content, content, snapshot.relative_path),
            presentation_impact=(
                f"Replaces {snapshot.size_bytes} existing bytes with {len(encoded)} bytes. "
                f"Old SHA-256: {snapshot.content_sha256}; new SHA-256: {new_hash}."
            ),
            parent_handle_identities=snapshot.parent_handle_identities,
        )
