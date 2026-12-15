"""Durable, bounded journal for a future create-only filesystem operation.

The journal records intent and verified milestones. It never stores file contents,
never executes filesystem operations, and never replays an operation during recovery.
Callers must use private application-state storage and hold a separate trusted approval.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import time
import secrets
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Callable, Iterator

from devbridge.windows_native_api import validate_component

MAX_CREATE_BYTES = 8 * 1024
MAX_JOURNAL_RECORDS = 4096
MAX_ACTIVE_TRANSACTIONS = 128
MAX_RELATIVE_PATH_CHARS = 1024
MAX_WORKSPACE_CHARS = 256
MAX_STAGE_NAME_CHARS = 64

_STAGE_NAME = re.compile(r"^\.__devbridge_stage__[0-9a-f]{32}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IDENTITY_TOKEN = re.compile(r"^[0-9a-f]{16}:[0-9a-f]{32}$")
_FILE_ID = re.compile(r"^[0-9a-f]{32}$")

def _sqlite_int64_from_uint64(value: int) -> int:
    """Encode an unsigned Windows volume serial in SQLite's signed INTEGER range."""
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("value must be an unsigned 64-bit integer.")
    return value if value <= 0x7FFFFFFFFFFFFFFF else value - 0x10000000000000000


def _uint64_from_sqlite_int64(value: int) -> int:
    """Decode the reversible two's-complement representation used by SQLite."""
    if not isinstance(value, int) or isinstance(value, bool) or not -0x8000000000000000 <= value <= 0x7FFFFFFFFFFFFFFF:
        raise ValueError("Stored volume serial is outside SQLite's signed 64-bit range.")
    return value if value >= 0 else value + 0x10000000000000000



class CreateJournalError(RuntimeError):
    """The create journal is unavailable, corrupt, or outside its supported schema."""


class CreateJournalConflict(RuntimeError):
    """A transaction transition or binding did not match the persisted record."""


class CreateTransactionState(StrEnum):
    PREPARING = "preparing"
    STAGED = "staged"
    READY = "ready"
    PUBLISHED = "published"
    ABORTED = "aborted"
    RECOVERY_REQUIRED = "recovery_required"


class RecoveryReason(StrEnum):
    UNKNOWN_STAGE_IDENTITY = "unknown_stage_identity"
    PARENT_IDENTITY_CHANGED = "parent_identity_changed"
    STAGE_IDENTITY_MISMATCH = "stage_identity_mismatch"
    TARGET_IDENTITY_MISMATCH = "target_identity_mismatch"
    EXPECTED_OBJECT_MISSING = "expected_object_missing"
    UNSAFE_OBJECT_METADATA = "unsafe_object_metadata"
    CLEANUP_FAILED = "cleanup_failed"
    JOURNAL_INCONSISTENT = "journal_inconsistent"
    OPERATOR_INTERVENTION = "operator_intervention"


@dataclass(frozen=True, slots=True)
class CreateFileIdentity:
    """Stable NTFS identity captured from a file HANDLE, never from a path string."""

    volume_serial: int
    file_id_hex: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.volume_serial, int)
            or isinstance(self.volume_serial, bool)
            or not 0 <= self.volume_serial <= 0xFFFFFFFFFFFFFFFF
        ):
            raise ValueError("volume_serial must be an unsigned 64-bit integer.")
        if not isinstance(self.file_id_hex, str) or not _FILE_ID.fullmatch(self.file_id_hex):
            raise ValueError("file_id_hex must be exactly 32 lowercase hexadecimal characters.")

    @property
    def token(self) -> str:
        """Canonical volume/file identity token matching the Windows parent-chain format."""
        return f"{self.volume_serial:016x}:{self.file_id_hex}"


@dataclass(frozen=True, slots=True)
class CreateTransaction:
    transaction_id: str
    state: CreateTransactionState
    workspace: str
    relative_path: str
    parent_path: str
    target_name: str
    stage_name: str
    parent_identity_chain: tuple[str, ...]
    expected_sha256: str
    expected_size_bytes: int
    stage_identity: CreateFileIdentity | None
    created_at: float
    updated_at: float
    recovery_reason: str | None


def _validate_text(value: object, field: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or value.strip() != value
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    ):
        raise ValueError(f"{field} must be a non-empty bounded string without control characters.")
    return value


def _validate_relative_path(path: str) -> tuple[tuple[str, ...], str]:
    _validate_text(path, "relative_path", MAX_RELATIVE_PATH_CHARS)
    if path.startswith("/") or "\\" in path:
        raise ValueError("relative_path must use forward slashes and remain workspace-relative.")
    parts = tuple(path.split("/"))
    if any(not part for part in parts):
        raise ValueError("relative_path contains an empty component.")
    for component in parts:
        validate_component(component)
    return parts[:-1], parts[-1]


def _validate_parent_identity_chain(values: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(values, tuple) or not 1 <= len(values) <= 64:
        raise ValueError("parent_identity_chain must contain 1 to 64 held-handle identities.")
    if any(not isinstance(value, str) or not _IDENTITY_TOKEN.fullmatch(value) for value in values):
        raise ValueError("parent_identity_chain contains an invalid volume/file identity token.")
    volumes = {value.split(":", 1)[0] for value in values}
    if len(volumes) != 1:
        raise ValueError("parent_identity_chain must remain on one local volume.")
    return values


def _validate_stage_name(stage_name: str) -> str:
    _validate_text(stage_name, "stage_name", MAX_STAGE_NAME_CHARS)
    if not _STAGE_NAME.fullmatch(stage_name):
        raise ValueError("stage_name is not a valid DevBridge random staging name.")
    return stage_name


def _validate_digest_and_size(digest: str, size_bytes: int) -> None:
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ValueError("expected_sha256 must be a lowercase SHA-256 hex digest.")
    if (
        not isinstance(size_bytes, int)
        or isinstance(size_bytes, bool)
        or not 0 <= size_bytes <= MAX_CREATE_BYTES
    ):
        raise ValueError(f"expected_size_bytes must be between 0 and {MAX_CREATE_BYTES}.")


class CreateTransactionJournal:
    """SQLite journal with atomic transitions and bounded retention.

    The caller chooses a private state-directory path. This class rejects a database
    symlink and restricts POSIX database-file permissions. On Windows, production
    callers must use from_private_state_directory() to verify and retain the protected
    state-directory HANDLE guard. Neither path defends against malicious code running
    as the same user or against administrators/kernel-level access.
    """

    _ACTIVE_STATES = (
        CreateTransactionState.PREPARING,
        CreateTransactionState.STAGED,
        CreateTransactionState.READY,
        CreateTransactionState.RECOVERY_REQUIRED,
    )

    def __init__(
        self,
        database_path: str | os.PathLike[str],
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._path = Path(database_path).expanduser().absolute()
        self._clock = clock
        self._path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if self._path.is_symlink():
                raise CreateJournalError("Create journal database must not be a symbolic link.")
            if self._path.exists() and not stat.S_ISREG(self._path.lstat().st_mode):
                raise CreateJournalError("Create journal path must be a regular file.")
            self._initialize()
            if os.name != "nt":
                os.chmod(self._path, 0o600)
        except CreateJournalError:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise CreateJournalError("Create journal initialization failed; file creation is disabled.") from exc

    @classmethod
    def from_private_state_directory(cls, state_directory):
        """Open the journal beneath a verified Windows private state-directory guard.

        The returned journal retains the directory HANDLE guard until close() is
        called. This prevents the guarded state directory from being renamed or
        deleted while SQLite opens the database by its canonical path.
        """
        from devbridge.windows_private_state import WindowsPrivateStateDirectory

        if not isinstance(state_directory, WindowsPrivateStateDirectory):
            raise TypeError("state_directory must be a verified WindowsPrivateStateDirectory.")
        if state_directory.closed:
            raise CreateJournalError("Private Windows state-directory guard is closed.")
        try:
            journal = cls(state_directory.database_path)
            state_directory.verify_child_file()
        except BaseException:
            state_directory.close()
            raise
        journal._state_directory_guard = state_directory
        return journal

    def close(self) -> None:
        """Release the optional private Windows state-directory HANDLE guard."""
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and not guard.closed:
            guard.close()

    def __enter__(self):
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and guard.closed:
            raise CreateJournalError("Private Windows state-directory guard is closed.")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def _connect(self) -> sqlite3.Connection:
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and guard.closed:
            raise CreateJournalError("Private Windows state-directory guard is closed.")
        try:
            connection = sqlite3.connect(self._path, timeout=5.0, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA busy_timeout = 5000")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA foreign_keys = ON")
            return connection
        except sqlite3.Error as exc:
            raise CreateJournalError("Create journal storage is unavailable.") from exc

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
        with self._transaction() as connection:
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version not in (0, 1):
                raise CreateJournalError("Unsupported create journal schema version.")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS create_transactions (
                    transaction_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    workspace TEXT NOT NULL,
                    relative_path TEXT NOT NULL,
                    parent_path TEXT NOT NULL,
                    target_name TEXT NOT NULL,
                    stage_name TEXT NOT NULL UNIQUE,
                    parent_identity_chain_json TEXT NOT NULL,
                    expected_sha256 TEXT NOT NULL,
                    expected_size_bytes INTEGER NOT NULL,
                    stage_volume_serial INTEGER,
                    stage_file_id_hex TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    recovery_reason TEXT
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS create_transaction_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transaction_id TEXT NOT NULL REFERENCES create_transactions(transaction_id),
                    event TEXT NOT NULL,
                    state TEXT NOT NULL,
                    occurred_at REAL NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                )
                """
            )
            connection.execute("CREATE INDEX IF NOT EXISTS idx_create_transactions_state ON create_transactions(state)")
            connection.execute("CREATE INDEX IF NOT EXISTS idx_create_events_transaction ON create_transaction_events(transaction_id)")
            connection.execute("PRAGMA user_version = 1")

    @staticmethod
    def _audit(
        connection: sqlite3.Connection,
        transaction_id: str,
        event: str,
        state: CreateTransactionState,
        occurred_at: float,
        detail: str = "",
    ) -> None:
        connection.execute(
            """
            INSERT INTO create_transaction_events(transaction_id, event, state, occurred_at, detail)
            VALUES (?, ?, ?, ?, ?)
            """,
            (transaction_id, event, state.value, occurred_at, detail),
        )

    @staticmethod
    def _record(row: sqlite3.Row) -> CreateTransaction:
        try:
            state = CreateTransactionState(row["state"])
            chain_value = json.loads(row["parent_identity_chain_json"])
            if not isinstance(chain_value, list):
                raise ValueError("parent identity chain must be a JSON array.")
            chain = tuple(chain_value)
            _validate_parent_identity_chain(chain)
            volume = row["stage_volume_serial"]
            file_id = row["stage_file_id_hex"]
            if (volume is None) != (file_id is None):
                raise ValueError("partial stage identity.")
            identity = CreateFileIdentity(_uint64_from_sqlite_int64(int(volume)), file_id) if volume is not None else None
            parents, target_name = _validate_relative_path(row["relative_path"])
            if target_name != row["target_name"]:
                raise ValueError("target name does not match relative path.")
            if "/".join(parents) != row["parent_path"]:
                raise ValueError("parent path does not match relative path.")
            _validate_stage_name(row["stage_name"])
            _validate_digest_and_size(row["expected_sha256"], int(row["expected_size_bytes"]))
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise CreateJournalError("Create journal record is corrupt; recovery must stop.") from exc
        if state in (
            CreateTransactionState.STAGED,
            CreateTransactionState.READY,
            CreateTransactionState.PUBLISHED,
        ) and identity is None:
            raise CreateJournalError("A staged, ready, or published journal record has no file identity.")
        if state is CreateTransactionState.PREPARING and identity is not None:
            raise CreateJournalError("A preparing journal record unexpectedly contains a stage identity.")
        _validate_text(row["workspace"], "workspace", MAX_WORKSPACE_CHARS)
        _validate_text(row["transaction_id"], "transaction_id", 128)
        reason = row["recovery_reason"]
        if reason is not None and reason not in {item.value for item in RecoveryReason}:
            raise CreateJournalError("Create journal recovery reason is unknown.")
        return CreateTransaction(
            transaction_id=row["transaction_id"],
            state=state,
            workspace=row["workspace"],
            relative_path=row["relative_path"],
            parent_path=row["parent_path"],
            target_name=row["target_name"],
            stage_name=row["stage_name"],
            parent_identity_chain=chain,
            expected_sha256=row["expected_sha256"],
            expected_size_bytes=int(row["expected_size_bytes"]),
            stage_identity=identity,
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
            recovery_reason=row["recovery_reason"],
        )

    def create(
        self,
        *,
        workspace: str,
        relative_path: str,
        stage_name: str,
        parent_identity_chain: tuple[str, ...],
        expected_sha256: str,
        expected_size_bytes: int,
    ) -> CreateTransaction:
        """Persist intent before any staging file is created."""
        _validate_text(workspace, "workspace", MAX_WORKSPACE_CHARS)
        parents, target_name = _validate_relative_path(relative_path)
        _validate_stage_name(stage_name)
        _validate_parent_identity_chain(parent_identity_chain)
        _validate_digest_and_size(expected_sha256, expected_size_bytes)
        now = float(self._clock())
        transaction_id = secrets.token_urlsafe(32)
        try:
            with self._transaction() as connection:
                total = int(connection.execute("SELECT COUNT(*) FROM create_transactions").fetchone()[0])
                active = int(
                    connection.execute(
                        "SELECT COUNT(*) FROM create_transactions WHERE state IN (?, ?, ?, ?)",
                        tuple(state.value for state in self._ACTIVE_STATES),
                    ).fetchone()[0]
                )
                if total >= MAX_JOURNAL_RECORDS:
                    raise CreateJournalConflict("Journal capacity reached; archive is required before new creates.")
                if active >= MAX_ACTIVE_TRANSACTIONS:
                    raise CreateJournalConflict("Too many unresolved create transactions; recovery is required.")
                connection.execute(
                    """
                    INSERT INTO create_transactions (
                        transaction_id, state, workspace, relative_path, parent_path,
                        target_name, stage_name, parent_identity_chain_json,
                        expected_sha256, expected_size_bytes, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        transaction_id,
                        CreateTransactionState.PREPARING.value,
                        workspace,
                        relative_path,
                        "/".join(parents),
                        target_name,
                        stage_name,
                        json.dumps(list(parent_identity_chain), separators=(",", ":")),
                        expected_sha256,
                        expected_size_bytes,
                        now,
                        now,
                    ),
                )
                self._audit(connection, transaction_id, "created", CreateTransactionState.PREPARING, now)
                row = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
            return self._record(row)
        except CreateJournalConflict:
            raise
        except sqlite3.IntegrityError as exc:
            raise CreateJournalConflict("Transaction ID or staging name is already in use.") from exc
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not persist create intent.") from exc

    def get(self, transaction_id: str) -> CreateTransaction:
        _validate_text(transaction_id, "transaction_id", 128)
        try:
            connection = self._connect()
            try:
                row = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
            finally:
                connection.close()
            if row is None:
                raise CreateJournalConflict("Create transaction does not exist.")
            return self._record(row)
        except CreateJournalConflict:
            raise
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not read create transaction.") from exc

    def list_recovery_candidates(self, *, limit: int = MAX_ACTIVE_TRANSACTIONS) -> tuple[CreateTransaction, ...]:
        """Return incomplete records only; reading them never triggers recovery or replay."""
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_ACTIVE_TRANSACTIONS:
            raise ValueError("limit must be between 1 and the active transaction cap.")
        states = (
            CreateTransactionState.PREPARING,
            CreateTransactionState.STAGED,
            CreateTransactionState.READY,
            CreateTransactionState.RECOVERY_REQUIRED,
        )
        try:
            connection = self._connect()
            try:
                rows = connection.execute(
                    "SELECT * FROM create_transactions WHERE state IN (?, ?, ?, ?) ORDER BY created_at LIMIT ?",
                    (*[state.value for state in states], limit),
                ).fetchall()
            finally:
                connection.close()
            return tuple(self._record(row) for row in rows)
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not list create recovery candidates.") from exc

    def mark_stage_created(
        self,
        transaction_id: str,
        *,
        stage_identity: CreateFileIdentity,
    ) -> CreateTransaction:
        """Bind the random stage name to the exact file HANDLE identity."""
        if not isinstance(stage_identity, CreateFileIdentity):
            raise TypeError("stage_identity must come from a verified open file HANDLE.")
        current = self.get(transaction_id)
        if current.state is not CreateTransactionState.PREPARING:
            raise CreateJournalConflict("Only a PREPARING transaction can bind a stage identity.")
        expected_volume = int(current.parent_identity_chain[-1].split(":", 1)[0], 16)
        if stage_identity.volume_serial != expected_volume:
            raise CreateJournalConflict("The staged file is not on the parent directory volume.")
        return self._transition(
            transaction_id,
            expected=(CreateTransactionState.PREPARING,),
            target=CreateTransactionState.STAGED,
            event="stage_identity_recorded",
            detail="handle_identity_bound",
            update={
                "stage_volume_serial": _sqlite_int64_from_uint64(stage_identity.volume_serial),
                "stage_file_id_hex": stage_identity.file_id_hex,
                "recovery_reason": None,
            },
        )

    def mark_ready(
        self,
        transaction_id: str,
        *,
        stage_identity: CreateFileIdentity,
        observed_sha256: str,
        observed_size_bytes: int,
    ) -> CreateTransaction:
        """Record READY only after same-HANDLE read-back verified the approved bytes."""
        _validate_digest_and_size(observed_sha256, observed_size_bytes)
        record = self.get(transaction_id)
        if record.state is not CreateTransactionState.STAGED:
            raise CreateJournalConflict("Only a staged transaction can become ready.")
        if record.stage_identity != stage_identity:
            raise CreateJournalConflict("READY stage identity does not match the journal binding.")
        if (
            observed_sha256 != record.expected_sha256
            or observed_size_bytes != record.expected_size_bytes
        ):
            raise CreateJournalConflict("READY content digest or size differs from the approved content.")
        return self._transition(
            transaction_id,
            expected=(CreateTransactionState.STAGED,),
            target=CreateTransactionState.READY,
            event="ready_verified",
            detail="same_handle_readback_matches",
            update={"recovery_reason": None},
        )

    def mark_published(
        self,
        transaction_id: str,
        *,
        published_identity: CreateFileIdentity,
    ) -> CreateTransaction:
        """Record publication only when the final name resolves to the stage's exact identity."""
        record = self.get(transaction_id)
        if record.state is not CreateTransactionState.READY:
            raise CreateJournalConflict("Only a READY transaction can become published.")
        if record.stage_identity != published_identity:
            raise CreateJournalConflict("Published identity does not match the staged file identity.")
        return self._transition(
            transaction_id,
            expected=(CreateTransactionState.READY,),
            target=CreateTransactionState.PUBLISHED,
            event="published_verified",
            detail="target_handle_identity_matches",
            update={"recovery_reason": None},
        )

    def mark_aborted_before_stage(self, transaction_id: str, *, stage_confirmed_absent: bool) -> CreateTransaction:
        """Abort PREPARING only after a handle-relative check confirmed no stage exists."""
        if stage_confirmed_absent is not True:
            raise ValueError("stage_confirmed_absent must be explicitly true.")
        return self._transition(
            transaction_id,
            expected=(CreateTransactionState.PREPARING,),
            target=CreateTransactionState.ABORTED,
            event="aborted",
            detail="stage_absent_before_identity_binding",
            update={"recovery_reason": None},
        )

    def mark_aborted_after_cleanup(
        self,
        transaction_id: str,
        *,
        cleanup_identity: CreateFileIdentity,
        target_identity: CreateFileIdentity | None,
        target_absence_confirmed: bool = False,
    ) -> CreateTransaction:
        """Abort only after exact-stage cleanup and a completed target identity/absence check."""
        if not isinstance(cleanup_identity, CreateFileIdentity):
            raise TypeError("cleanup_identity must come from the exact staged-file HANDLE.")
        if target_identity is not None and not isinstance(target_identity, CreateFileIdentity):
            raise TypeError("target_identity must be None or come from the target HANDLE.")
        if target_identity is None and target_absence_confirmed is not True:
            raise ValueError("A missing target requires explicit handle-relative absence confirmation.")
        if target_identity is not None and target_absence_confirmed is not False:
            raise ValueError("target_absence_confirmed must be false when a target identity is supplied.")
        record = self.get(transaction_id)
        if record.state not in (CreateTransactionState.STAGED, CreateTransactionState.READY):
            raise CreateJournalConflict("Only STAGED or READY transactions can be aborted after cleanup.")
        if record.stage_identity != cleanup_identity:
            raise CreateJournalConflict("Cleanup identity does not match the exact staged file.")
        if target_identity == cleanup_identity:
            raise CreateJournalConflict("The target still identifies the staged object; it cannot be marked aborted.")
        return self._transition(
            transaction_id,
            expected=(CreateTransactionState.STAGED, CreateTransactionState.READY),
            target=CreateTransactionState.ABORTED,
            event="aborted",
            detail="exact_stage_handle_removed",
            update={"recovery_reason": None},
        )

    def mark_recovery_required(
        self,
        transaction_id: str,
        *,
        reason: RecoveryReason,
    ) -> CreateTransaction:
        if not isinstance(reason, RecoveryReason):
            raise ValueError("A known RecoveryReason is required.")
        return self._transition(
            transaction_id,
            expected=(
                CreateTransactionState.PREPARING,
                CreateTransactionState.STAGED,
                CreateTransactionState.READY,
                CreateTransactionState.PUBLISHED,
            ),
            target=CreateTransactionState.RECOVERY_REQUIRED,
            event="recovery_required",
            detail=reason.value,
            update={"recovery_reason": reason.value},
        )

    def _transition(
        self,
        transaction_id: str,
        *,
        expected: tuple[CreateTransactionState, ...],
        target: CreateTransactionState,
        event: str,
        detail: str,
        update: dict[str, object],
    ) -> CreateTransaction:
        _validate_text(transaction_id, "transaction_id", 128)
        now = float(self._clock())
        allowed_columns = {
            "stage_volume_serial",
            "stage_file_id_hex",
            "recovery_reason",
        }
        if set(update) - allowed_columns:
            raise ValueError("Unsupported journal update field.")
        assignments = ["state = ?", "updated_at = ?"] + [f"{key} = ?" for key in update]
        values: list[object] = [target.value, now, *update.values(), transaction_id, *[s.value for s in expected]]
        placeholders = ",".join("?" for _ in expected)
        try:
            with self._transaction() as connection:
                cursor = connection.execute(
                    f"UPDATE create_transactions SET {', '.join(assignments)} "
                    f"WHERE transaction_id = ? AND state IN ({placeholders})",
                    values,
                )
                if cursor.rowcount != 1:
                    row = connection.execute(
                        "SELECT state FROM create_transactions WHERE transaction_id = ?",
                        (transaction_id,),
                    ).fetchone()
                    if row is None:
                        raise CreateJournalConflict("Create transaction does not exist.")
                    raise CreateJournalConflict(
                        f"Invalid transaction transition from {row['state']} to {target.value}."
                    )
                self._audit(connection, transaction_id, event, target, now, detail)
                row = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
            return self._record(row)
        except CreateJournalConflict:
            raise
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not update create transaction.") from exc

    def audit_events(self, transaction_id: str) -> tuple[dict[str, object], ...]:
        _validate_text(transaction_id, "transaction_id", 128)
        try:
            connection = self._connect()
            try:
                rows = connection.execute(
                    """
                    SELECT event, state, occurred_at, detail
                    FROM create_transaction_events
                    WHERE transaction_id = ? ORDER BY event_id
                    """,
                    (transaction_id,),
                ).fetchall()
            finally:
                connection.close()
            if not rows:
                if self._exists(transaction_id):
                    return ()
                raise CreateJournalConflict("Create transaction does not exist.")
            return tuple(
                {
                    "event": row["event"],
                    "state": row["state"],
                    "occurred_at": float(row["occurred_at"]),
                    "detail": row["detail"],
                }
                for row in rows
            )
        except CreateJournalConflict:
            raise
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not read create journal audit events.") from exc

    def _exists(self, transaction_id: str) -> bool:
        connection = self._connect()
        try:
            return connection.execute(
                "SELECT 1 FROM create_transactions WHERE transaction_id = ?",
                (transaction_id,),
            ).fetchone() is not None
        finally:
            connection.close()
