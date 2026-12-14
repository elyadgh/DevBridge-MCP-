import pytest

from devbridge.errors import DomainError, ErrorCode, OperationResult


def test_success_result_contains_value() -> None:
    result = OperationResult.success("ready")
    assert result.ok is True
    assert result.value == "ready"
    assert result.error is None


def test_failure_result_contains_domain_error() -> None:
    error = DomainError(ErrorCode.PERMISSION_DENIED, "Access denied.")
    result = OperationResult.failure(error)
    assert result.ok is False
    assert result.error is error


def test_result_rejects_inconsistent_state() -> None:
    with pytest.raises(ValueError, match="must contain a domain error"):
        OperationResult(ok=False)


def test_domain_error_has_stable_code_and_message() -> None:
    error = DomainError(ErrorCode.NOT_FOUND, "Workspace not found.")
    assert error.code == ErrorCode.NOT_FOUND
    assert str(error) == "Workspace not found."
