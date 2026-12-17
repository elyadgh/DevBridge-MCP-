"""Persistent, single-use approval state machine.

This module is deliberately not registered as an MCP tool. The decision method is an
internal seam for a future trusted local UI; it must never be called from AI-controlled
tool arguments or an MCP request.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Callable, Iterator


MAX_ARGUMENT_BYTES = 64 * 1024
MIN_TTL_SECONDS = 1
MAX_TTL_SECONDS = 600


class ApprovalStoreError(RuntimeError):
    """Persistence is unavailable or corrupt; callers must fail closed."""


class ApprovalConflict(RuntimeError):
    """The approval is missing, stale, expired, replayed, or incorrectly bound."""


class ApprovalState(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CONSUMED = "consumed"
    INVALIDATED = "invalidated"


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    request_id: str
    state: ApprovalState
    client_id: str
    session_id: str
    workspace: str
    operation: str
    arguments: dict[str, object]
    resource_fingerprint: str
    created_at: float
    expires_at: float
    decision_at: float | None


def _validate_json_value(value: object) -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Operation arguments must contain only finite JSON numbers.")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item)
        return
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("JSON object keys must be strings.")
        for item in value.values():
            _validate_json_value(item)
        return
    raise ValueError("Operation arguments must contain only JSON values.")


def canonicalize_arguments(arguments: dict[str, object]) -> str:
    """Return deterministic JSON for an exact operation-argument binding."""
    if not isinstance(arguments, dict):
        raise ValueError("Operation arguments must be a JSON object.")
    _validate_json_value(arguments)
    try:
        encoded = json.dumps(
            arguments,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("Operation arguments must contain only finite JSON values.") from exc
    if len(encoded.encode("utf-8")) > MAX_ARGUMENT_BYTES:
        raise ValueError("Operation arguments exceed the 64 KiB approval limit.")
    return encoded


def fingerprint_arguments(arguments: dict[str, object]) -> str:
    """Hash canonical arguments without exposing them in audit metadata."""
    return hashlib.sha256(canonicalize_arguments(arguments).encode("utf-8")).hexdigest()


class ApprovalStore:
    """SQLite-backed approval state machine with atomic single-use consumption.

    Constructing a store represents a server start. Any previously pending or approved
    requests are expired immediately: persisted approvals never survive a process restart.
    The caller must supply a private application-state database path.
    """

    def __init__(
        self,
        database_path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        invalidate_stale_on_open: bool = True,
    ) -> None:
        if not isinstance(invalidate_stale_on_open, bool):
            raise ValueError("invalidate_stale_on_open must be boolean.")
        self._path = Path(database_path).expanduser().absolute()
        self._clock = clock
        self._invalidate_stale_on_open = invalidate_stale_on_open
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if self._path.exists() and self._path.is_symlink():
            raise ApprovalStoreError("Approval database must not be a symbolic link.")
        self._initialize()

    @classmethod
    def from_private_state_directory(
        cls,
        state_directory,
        *,
        invalidate_stale_on_open: bool = True,
    ):
        """Open approvals.sqlite3 under a verified Windows private-state HANDLE guard."""
        from devbridge.windows_private_state import WindowsPrivateStateDirectory

        if not isinstance(state_directory, WindowsPrivateStateDirectory):
            raise TypeError("state_directory must be a verified WindowsPrivateStateDirectory.")
        if state_directory.closed:
            raise ApprovalStoreError("Private Windows state-directory guard is closed.")
        try:
            store = cls(
                state_directory.path_for("approvals.sqlite3"),
                invalidate_stale_on_open=invalidate_stale_on_open,
            )
            state_directory.verify_child_file("approvals.sqlite3")
        except BaseException:
            state_directory.close()
            raise
        store._state_directory_guard = state_directory
        return store

    def close(self) -> None:
        """Release the optional private Windows state-directory HANDLE guard."""
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and not guard.closed:
            guard.close()

    def __enter__(self):
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and guard.closed:
            raise ApprovalStoreError("Private Windows state-directory guard is closed.")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def _connect(self) -> sqlite3.Connection:
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and guard.closed:
            raise ApprovalStoreError("Private Windows state-directory guard is closed.")
        try:
            connection = sqlite3.connect(self._path, timeout=5.0, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA busy_timeout = 5000")
            connection.execute("PRAGMA synchronous = FULL")
            return connection
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Approval database is unavailable.") from exc

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        try:
            with self._transaction() as connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS approvals (
                        request_id TEXT PRIMARY KEY,
                        state TEXT NOT NULL,
                        client_id TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        workspace TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        arguments_json TEXT NOT NULL,
                        resource_fingerprint TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL,
                        decision_at REAL,
                        decision_reason TEXT
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS approval_audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        request_id TEXT NOT NULL,
                        event TEXT NOT NULL,
                        state TEXT NOT NULL,
                        occurred_at REAL NOT NULL,
                        detail TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version not in (0, 1):
                    raise ApprovalStoreError("Unsupported approval database schema version.")
                connection.execute("PRAGMA user_version = 1")
                if self._invalidate_stale_on_open:
                    now = self._clock()
                    stale = connection.execute(
                        "SELECT request_id, state FROM approvals WHERE state IN (?, ?)",
                        (ApprovalState.PENDING.value, ApprovalState.APPROVED.value),
                    ).fetchall()
                    connection.execute(
                        "UPDATE approvals SET state = ?, decision_at = ?, decision_reason = ? "
                        "WHERE state IN (?, ?)",
                        (
                            ApprovalState.EXPIRED.value,
                            now,
                            "server_restart",
                            ApprovalState.PENDING.value,
                            ApprovalState.APPROVED.value,
                        ),
                    )
                    for row in stale:
                        self._audit(
                            connection,
                            row["request_id"],
                            "server_restart",
                            ApprovalState.EXPIRED,
                            now,
                            "outstanding approval invalidated on startup",
                        )
        except ApprovalStoreError:
            raise
        except (sqlite3.Error, OSError) as exc:
            raise ApprovalStoreError("Approval database initialization failed; approvals are disabled.") from exc
        if os.name != "nt":
            try:
                os.chmod(self._path, 0o600)
            except OSError as exc:
                raise ApprovalStoreError("Could not restrict approval database permissions.") from exc

    @staticmethod
    def _audit(
        connection: sqlite3.Connection,
        request_id: str,
        event: str,
        state: ApprovalState,
        occurred_at: float,
        detail: str = "",
    ) -> None:
        connection.execute(
            "INSERT INTO approval_audit(request_id, event, state, occurred_at, detail) "
            "VALUES (?, ?, ?, ?, ?)",
            (request_id, event, state.value, occurred_at, detail),
        )

    @staticmethod
    def _record(row: sqlite3.Row) -> ApprovalRecord:
        try:
            arguments = json.loads(row["arguments_json"])
        except (TypeError, json.JSONDecodeError, ValueError) as exc:
            raise ApprovalStoreError("Approval record is corrupt; refusing to use it.") from exc
        if not isinstance(arguments, dict):
            raise ApprovalStoreError("Approval arguments are corrupt; refusing to use them.")
        try:
            state = ApprovalState(row["state"])
        except ValueError as exc:
            raise ApprovalStoreError("Approval state is corrupt; refusing to use it.") from exc
        return ApprovalRecord(
            request_id=row["request_id"],
            state=state,
            client_id=row["client_id"],
            session_id=row["session_id"],
            workspace=row["workspace"],
            operation=row["operation"],
            arguments=arguments,
            resource_fingerprint=row["resource_fingerprint"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            decision_at=row["decision_at"],
        )

    @staticmethod
    def _require_text(value: str, field: str, limit: int = 256) -> None:
        if not isinstance(value, str) or not value.strip() or len(value) > limit or "\x00" in value:
            raise ValueError(f"{field} must be a non-empty bounded string.")

    def create_request(
        self,
        *,
        client_id: str,
        session_id: str,
        workspace: str,
        operation: str,
        arguments: dict[str, object],
        resource_fingerprint: str,
        ttl_seconds: int = 120,
    ) -> ApprovalRecord:
        for value, field in (
            (client_id, "client_id"),
            (session_id, "session_id"),
            (workspace, "workspace"),
            (operation, "operation"),
            (resource_fingerprint, "resource_fingerprint"),
        ):
            self._require_text(value, field)
        if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool):
            raise ValueError("ttl_seconds must be an integer.")
        if not MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError("Approval TTL must be between 1 and 600 seconds.")
        arguments_json = canonicalize_arguments(arguments)
        now = self._clock()
        request_id = secrets.token_urlsafe(32)
        expires_at = now + ttl_seconds
        try:
            with self._transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO approvals (
                        request_id, state, client_id, session_id, workspace, operation,
                        arguments_json, resource_fingerprint, created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        request_id,
                        ApprovalState.PENDING.value,
                        client_id,
                        session_id,
                        workspace,
                        operation,
                        arguments_json,
                        resource_fingerprint,
                        now,
                        expires_at,
                    ),
                )
                self._audit(connection, request_id, "created", ApprovalState.PENDING, now)
                row = connection.execute(
                    "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                ).fetchone()
            return self._record(row)
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not persist approval request.") from exc

    def get_request(self, request_id: str) -> ApprovalRecord:
        self._require_text(request_id, "request_id", 128)
        now = self._clock()
        try:
            with self._transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                ).fetchone()
                if row is None:
                    raise ApprovalConflict("Approval request does not exist.")
                try:
                    state = ApprovalState(row["state"])
                except ValueError as exc:
                    raise ApprovalStoreError("Approval state is corrupt; refusing to use it.") from exc
                if state in (ApprovalState.PENDING, ApprovalState.APPROVED) and now >= row["expires_at"]:
                    connection.execute(
                        "UPDATE approvals SET state = ?, decision_at = ?, decision_reason = ? "
                        "WHERE request_id = ? AND state = ?",
                        (ApprovalState.EXPIRED.value, now, "ttl_elapsed", request_id, state.value),
                    )
                    self._audit(connection, request_id, "expired", ApprovalState.EXPIRED, now)
                    row = connection.execute(
                        "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                    ).fetchone()
            return self._record(row)
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not read approval request.") from exc

    def decide(self, request_id: str, *, approved: bool) -> ApprovalRecord:
        """Record a decision; callable only by a future trusted local approval adapter.

        This method is intentionally not exposed through MCP. Its caller must be a
        separately authenticated, user-controlled UI, never an AI client.
        """
        if not isinstance(approved, bool):
            raise ValueError("approved must be boolean.")
        self._require_text(request_id, "request_id", 128)
        now = self._clock()
        target = ApprovalState.APPROVED if approved else ApprovalState.REJECTED
        try:
            with self._transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                ).fetchone()
                if row is None:
                    raise ApprovalConflict("Approval request does not exist.")
                if row["state"] != ApprovalState.PENDING.value:
                    raise ApprovalConflict("Only a pending approval can receive a decision.")
                if now >= row["expires_at"]:
                    connection.execute(
                        "UPDATE approvals SET state = ?, decision_at = ?, decision_reason = ? "
                        "WHERE request_id = ? AND state = ?",
                        (
                            ApprovalState.EXPIRED.value,
                            now,
                            "ttl_elapsed",
                            request_id,
                            ApprovalState.PENDING.value,
                        ),
                    )
                    self._audit(connection, request_id, "expired", ApprovalState.EXPIRED, now)
                    expired = True
                else:
                    connection.execute(
                        "UPDATE approvals SET state = ?, decision_at = ? "
                        "WHERE request_id = ? AND state = ?",
                        (target.value, now, request_id, ApprovalState.PENDING.value),
                    )
                    self._audit(connection, request_id, target.value, target, now)
                    expired = False
                updated = connection.execute(
                    "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                ).fetchone()
            if expired:
                raise ApprovalConflict("Approval request has expired.")
            return self._record(updated)
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not record approval decision.") from exc

    def consume(
        self,
        request_id: str,
        *,
        client_id: str,
        session_id: str,
        workspace: str,
        operation: str,
        arguments: dict[str, object],
        resource_fingerprint: str,
    ) -> ApprovalRecord:
        """Atomically consume one approved request after exact binding revalidation."""
        expected_json = canonicalize_arguments(arguments)
        expected = (client_id, session_id, workspace, operation, expected_json, resource_fingerprint)
        for value, field in (
            (client_id, "client_id"),
            (session_id, "session_id"),
            (workspace, "workspace"),
            (operation, "operation"),
            (resource_fingerprint, "resource_fingerprint"),
        ):
            self._require_text(value, field)
        self._require_text(request_id, "request_id", 128)
        now = self._clock()
        mismatch = False
        expired = False
        try:
            with self._transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                ).fetchone()
                if row is None:
                    raise ApprovalConflict("Approval request does not exist.")
                if row["state"] != ApprovalState.APPROVED.value:
                    raise ApprovalConflict("Approval is not approved or has already been used.")
                if now >= row["expires_at"]:
                    connection.execute(
                        "UPDATE approvals SET state = ?, decision_at = ?, decision_reason = ? "
                        "WHERE request_id = ? AND state = ?",
                        (
                            ApprovalState.EXPIRED.value,
                            now,
                            "ttl_elapsed",
                            request_id,
                            ApprovalState.APPROVED.value,
                        ),
                    )
                    self._audit(connection, request_id, "expired", ApprovalState.EXPIRED, now)
                    expired = True
                else:
                    actual = (
                        row["client_id"],
                        row["session_id"],
                        row["workspace"],
                        row["operation"],
                        row["arguments_json"],
                        row["resource_fingerprint"],
                    )
                    if actual != expected:
                        connection.execute(
                            "UPDATE approvals SET state = ?, decision_at = ?, decision_reason = ? "
                            "WHERE request_id = ? AND state = ?",
                            (
                                ApprovalState.INVALIDATED.value,
                                now,
                                "binding_mismatch",
                                request_id,
                                ApprovalState.APPROVED.value,
                            ),
                        )
                        self._audit(
                            connection,
                            request_id,
                            "invalidated",
                            ApprovalState.INVALIDATED,
                            now,
                            "approval binding mismatch",
                        )
                        mismatch = True
                    else:
                        connection.execute(
                            "UPDATE approvals SET state = ?, decision_at = ? "
                            "WHERE request_id = ? AND state = ?",
                            (
                                ApprovalState.CONSUMED.value,
                                now,
                                request_id,
                                ApprovalState.APPROVED.value,
                            ),
                        )
                        self._audit(connection, request_id, "consumed", ApprovalState.CONSUMED, now)
                updated = connection.execute(
                    "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                ).fetchone()
            if expired:
                raise ApprovalConflict("Approval request has expired.")
            if mismatch:
                raise ApprovalConflict("Approval binding changed; a new approval is required.")
            return self._record(updated)
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not consume approval.") from exc

    def invalidate_approved(
        self,
        request_id: str,
        *,
        client_id: str,
        session_id: str,
        workspace: str,
        reason: str,
    ) -> ApprovalRecord:
        """Invalidate one approved request after failed pre-commit revalidation.

        The requester binding is checked before changing state so a different local
        session cannot invalidate another request. Reasons are closed and contain no
        caller-controlled paths or file content.
        """
        allowed_reasons = {
            "authorization_denied",
            "policy_changed",
            "resource_changed",
            "workspace_changed",
            "operation_mismatch",
        }
        for value, field in (
            (client_id, "client_id"),
            (session_id, "session_id"),
            (workspace, "workspace"),
            (request_id, "request_id"),
        ):
            self._require_text(value, field, 128 if field == "request_id" else 256)
        if not isinstance(reason, str) or reason not in allowed_reasons:
            raise ValueError("Invalid approval invalidation reason.")

        now = self._clock()
        try:
            with self._transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                ).fetchone()
                if row is None:
                    raise ApprovalConflict("Approval request does not exist.")
                if (
                    row["client_id"] != client_id
                    or row["session_id"] != session_id
                    or row["workspace"] != workspace
                ):
                    raise ApprovalConflict("Approval request belongs to a different requester context.")
                if row["state"] != ApprovalState.APPROVED.value:
                    raise ApprovalConflict("Only an approved request can be invalidated.")
                connection.execute(
                    "UPDATE approvals SET state = ?, decision_at = ?, decision_reason = ? "
                    "WHERE request_id = ? AND state = ?",
                    (
                        ApprovalState.INVALIDATED.value,
                        now,
                        reason,
                        request_id,
                        ApprovalState.APPROVED.value,
                    ),
                )
                self._audit(
                    connection,
                    request_id,
                    "invalidated",
                    ApprovalState.INVALIDATED,
                    now,
                    reason,
                )
                updated = connection.execute(
                    "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
                ).fetchone()
            return self._record(updated)
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not invalidate approval.") from exc

    def invalidate_session_approvals(
        self,
        client_id: str,
        session_id: str,
        *,
        reason: str = "session_closed",
    ) -> int:
        """Invalidate pending/approved requests bound to one exact closed session."""
        self._require_text(client_id, "client_id")
        self._require_text(session_id, "session_id")
        if reason != "session_closed":
            raise ValueError("Invalid session-approval invalidation reason.")
        now = self._clock()
        try:
            with self._transaction() as connection:
                rows = connection.execute(
                    """
                    SELECT request_id FROM approvals
                    WHERE client_id = ? AND session_id = ? AND state IN (?, ?)
                    ORDER BY request_id
                    """,
                    (
                        client_id,
                        session_id,
                        ApprovalState.PENDING.value,
                        ApprovalState.APPROVED.value,
                    ),
                ).fetchall()
                connection.execute(
                    """
                    UPDATE approvals
                    SET state = ?, decision_at = ?, decision_reason = ?
                    WHERE client_id = ? AND session_id = ? AND state IN (?, ?)
                    """,
                    (
                        ApprovalState.INVALIDATED.value,
                        now,
                        reason,
                        client_id,
                        session_id,
                        ApprovalState.PENDING.value,
                        ApprovalState.APPROVED.value,
                    ),
                )
                for row in rows:
                    self._audit(
                        connection,
                        row["request_id"],
                        "session_closed",
                        ApprovalState.INVALIDATED,
                        now,
                        reason,
                    )
            return len(rows)
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not invalidate session approvals.") from exc

    def invalidate_client_approvals(self, client_id: str, *, reason: str) -> int:
        """Invalidate every pending/approved request owned by one revoked client.

        The update is transactional with trusted UI decisions. Consumed, rejected,
        expired, and already-invalidated requests remain unchanged.
        """
        self._require_text(client_id, "client_id")
        allowed_reasons = {
            "credential_revoked",
            "credential_rotated",
            "client_disabled",
        }
        if not isinstance(reason, str) or reason not in allowed_reasons:
            raise ValueError("Invalid client-approval invalidation reason.")
        now = self._clock()
        try:
            with self._transaction() as connection:
                rows = connection.execute(
                    """
                    SELECT request_id FROM approvals
                    WHERE client_id = ? AND state IN (?, ?)
                    ORDER BY request_id
                    """,
                    (client_id, ApprovalState.PENDING.value, ApprovalState.APPROVED.value),
                ).fetchall()
                connection.execute(
                    """
                    UPDATE approvals
                    SET state = ?, decision_at = ?, decision_reason = ?
                    WHERE client_id = ? AND state IN (?, ?)
                    """,
                    (
                        ApprovalState.INVALIDATED.value,
                        now,
                        reason,
                        client_id,
                        ApprovalState.PENDING.value,
                        ApprovalState.APPROVED.value,
                    ),
                )
                for row in rows:
                    self._audit(
                        connection,
                        row["request_id"],
                        "client_revocation",
                        ApprovalState.INVALIDATED,
                        now,
                        reason,
                    )
            return len(rows)
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not invalidate client approvals.") from exc

    def record_process_outcome(
        self,
        request_id: str,
        *,
        event: str,
        tool_id: str,
        executable_sha256: str,
        arguments_sha256: str,
        process_id: int | None,
        exit_code: int | None,
        timed_out: bool,
        output_limit_exceeded: bool,
        duration_ms: int,
        failure_type: str | None = None,
    ) -> None:
        """Persist a redacted outcome for one consumed process approval.

        Raw arguments, stdout, stderr, and environment values are deliberately not
        copied into this outcome event. The original approval record remains the
        exact argument binding.
        """
        if not isinstance(event, str) or event not in {"process_completed", "process_failed"}:
            raise ValueError("Invalid process outcome event.")
        self._require_text(request_id, "request_id", 128)
        self._require_text(tool_id, "tool_id", 32)
        for value, field in (
            (executable_sha256, "executable_sha256"),
            (arguments_sha256, "arguments_sha256"),
        ):
            if (
                not isinstance(value, str)
                or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
            ):
                raise ValueError(f"{field} must be a lowercase SHA-256 digest.")
        if process_id is not None and (
            not isinstance(process_id, int) or isinstance(process_id, bool) or process_id <= 0
        ):
            raise ValueError("process_id must be a positive integer or null.")
        if exit_code is not None and (
            not isinstance(exit_code, int)
            or isinstance(exit_code, bool)
            or not 0 <= exit_code <= 0xFFFFFFFF
        ):
            raise ValueError("exit_code must be a Windows process exit code or null.")
        if not isinstance(timed_out, bool) or not isinstance(output_limit_exceeded, bool):
            raise ValueError("Process outcome flags must be boolean.")
        if (
            not isinstance(duration_ms, int)
            or isinstance(duration_ms, bool)
            or not 0 <= duration_ms <= 120_000
        ):
            raise ValueError("duration_ms is outside the supported range.")
        if event == "process_completed":
            if process_id is None or exit_code is None or failure_type is not None:
                raise ValueError("A completed process outcome requires process ID and exit code.")
        else:
            if (
                process_id is not None
                or exit_code is not None
                or timed_out
                or output_limit_exceeded
                or not isinstance(failure_type, str)
                or not failure_type.isidentifier()
                or len(failure_type) > 64
            ):
                raise ValueError("A failed process outcome requires only a bounded exception type name.")

        detail = json.dumps(
            {
                "tool_id": tool_id,
                "executable_sha256": executable_sha256,
                "arguments_sha256": arguments_sha256,
                "process_id": process_id,
                "exit_code": exit_code,
                "timed_out": timed_out,
                "output_limit_exceeded": output_limit_exceeded,
                "duration_ms": duration_ms,
                "failure_type": failure_type,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        now = self._clock()
        try:
            with self._transaction() as connection:
                row = connection.execute(
                    "SELECT state, operation FROM approvals WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                if row is None:
                    raise ApprovalConflict("Approval request does not exist.")
                if (
                    row["state"] != ApprovalState.CONSUMED.value
                    or row["operation"] != "process.execute"
                ):
                    raise ApprovalConflict("A consumed process approval is required for outcome audit.")
                self._audit(
                    connection,
                    request_id,
                    event,
                    ApprovalState.CONSUMED,
                    now,
                    detail,
                )
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not persist process outcome audit.") from exc

    def audit_events(self, request_id: str) -> list[dict[str, object]]:
        self._require_text(request_id, "request_id", 128)
        connection = self._connect()
        try:
            rows = connection.execute(
                "SELECT event, state, occurred_at, detail FROM approval_audit "
                "WHERE request_id = ? ORDER BY id",
                (request_id,),
            ).fetchall()
            return [dict(row) for row in rows]
        except sqlite3.Error as exc:
            raise ApprovalStoreError("Could not read approval audit events.") from exc
        finally:
            connection.close()
