"""Shared domain errors and operation result types.

These types deliberately contain no transport-specific or operating-system-specific
behavior. Application services can map them to MCP responses at the adapter boundary.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Generic, TypeVar


class ErrorCode(StrEnum):
    """Stable machine-readable error categories."""

    INVALID_ARGUMENT = "invalid_argument"
    NOT_FOUND = "not_found"
    PERMISSION_DENIED = "permission_denied"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_INVALID = "approval_invalid"
    RESOURCE_CONFLICT = "resource_conflict"
    RESOURCE_LIMIT = "resource_limit"
    OPERATION_FAILED = "operation_failed"


class DomainError(Exception):
    """Expected application-level failure safe to map at an adapter boundary."""

    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class OperationResult(Generic[T]):
    """Explicit success/failure value for application operations."""

    ok: bool
    value: T | None = None
    error: DomainError | None = None

    def __post_init__(self) -> None:
        if self.ok and self.error is not None:
            raise ValueError("A successful result cannot contain an error.")
        if not self.ok and self.error is None:
            raise ValueError("A failed result must contain a domain error.")

    @classmethod
    def success(cls, value: T) -> OperationResult[T]:
        return cls(ok=True, value=value)

    @classmethod
    def failure(cls, error: DomainError) -> OperationResult[T]:
        return cls(ok=False, error=error)
