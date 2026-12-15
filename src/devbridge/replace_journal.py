"""Versioned, append-audited journal for approval-bound file replacement.

This module records intent and verified milestones only. It never performs filesystem
operations, replays a rename, consumes an approval, or removes a backup.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Callable, Iterator

from devbridge.create_journal import CreateFileIdentity
from devbridge.windows_native_api import validate_component

MAX_REPLACE_BYTES = 1024 * 1024
MAX_RECORDS = 2048
MAX_ACTIVE = 64
MAX_PATH_CHARS = 1024
MAX_WORKSPACE_CHARS = 256
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IDENTITY = re.compile(r"^[0-9a-f]{16}:[0-9a-f]{32}$")
_STAGE = re.compile(r"^\.__devbridge_replace_stage__[0-9a-f]{32}$")
_BACKUP = re.compile(r"^\.__devbridge_replace_backup__[0-9a-f]{32}$")


class ReplaceJournalError(RuntimeError):
    """The replacement journal is unavailable, corrupt, or unsupported."""


class ReplaceJournalConflict(RuntimeError):
    """A replacement transaction transition or binding did not match."""


class ReplaceState(StrEnum):
    PREPARING = "preparing"
    STAGED = "staged"
    READY = "ready"
    BACKUP_PRESERVE_PENDING = "backup_preserve_pending"
    BACKUP_PRESERVED = "backup_preserved"
    STAGE_CLEANUP_PENDING = "stage_cleanup_pending"
    PUBLISHED = "published"
    RESTORED = "restored"
    CLEANUP_PENDING = "cleanup_pending"
    ABORTED = "aborted"
    RECOVERY_REQUIRED = "recovery_required"


class ReplaceReason(StrEnum):
    UNKNOWN_STAGE_IDENTITY = "unknown_stage_identity"
    ORIGINAL_IDENTITY_CHANGED = "original_identity_changed"
    BACKUP_IDENTITY_MISMATCH = "backup_identity_mismatch"
    STAGE_IDENTITY_MISMATCH = "stage_identity_mismatch"
    TARGET_IDENTITY_MISMATCH = "target_identity_mismatch"
    PARENT_IDENTITY_CHANGED = "parent_identity_changed"
    CONTENT_MISMATCH = "content_mismatch"
    NAME_COLLISION = "name_collision"
    INCOMPLETE_OBSERVATION = "incomplete_observation"
    JOURNAL_INCONSISTENT = "journal_inconsistent"
    OPERATOR_INTERVENTION = "operator_intervention"


@dataclass(frozen=True, slots=True)
class ReplaceTransaction:
    transaction_id: str
    state: ReplaceState
    workspace: str
    relative_path: str
    parent_path: str
    target_name: str
    stage_name: str
    backup_name: str
    parent_identity_chain: tuple[str, ...]
    original_identity: CreateFileIdentity
    stage_identity: CreateFileIdentity | None
    backup_identity: CreateFileIdentity | None
    expected_old_sha256: str
    expected_old_size_bytes: int
    expected_new_sha256: str
    expected_new_size_bytes: int
    created_at: float
    updated_at: float
    recovery_reason: str | None


def _text(value: object, field: str, maximum: int) -> str:
    if (
        not isinstance(value, str) or not value or len(value) > maximum
        or value.strip() != value
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    ):
        raise ValueError(f"{field} must be a bounded non-empty string without control characters.")
    return value


def _path(value: str) -> tuple[tuple[str, ...], str]:
    _text(value, "relative_path", MAX_PATH_CHARS)
    if value.startswith("/") or "\\" in value:
        raise ValueError("relative_path must be workspace-relative and use forward slashes.")
    parts = tuple(value.split("/"))
    if not parts or any(not part for part in parts):
        raise ValueError("relative_path contains an empty component.")
    for part in parts:
        validate_component(part)
    return parts[:-1], parts[-1]


def _parent_chain(values: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(values, tuple) or not 1 <= len(values) <= 64:
        raise ValueError("parent_identity_chain must contain 1 to 64 identities.")
    if any(not isinstance(v, str) or not _IDENTITY.fullmatch(v) for v in values):
        raise ValueError("parent_identity_chain contains an invalid identity token.")
    if len({v.split(":", 1)[0] for v in values}) != 1:
        raise ValueError("parent_identity_chain must remain on one volume.")
    return values


def _digest_size(digest: str, size: int, field: str) -> None:
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ValueError(f"{field} must be a lowercase SHA-256 digest.")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_REPLACE_BYTES:
        raise ValueError(f"{field} size must be between 0 and {MAX_REPLACE_BYTES}.")


def _identity(value: CreateFileIdentity | None, field: str, *, required: bool = False):
    if value is None and required:
        raise ValueError(f"{field} is required.")
    if value is not None and not isinstance(value, CreateFileIdentity):
        raise TypeError(f"{field} must be a verified HANDLE identity.")
    return value


class ReplaceTransactionJournal:
    """SQLite journal; use a verified private state directory in production."""

    _ACTIVE = (
        ReplaceState.PREPARING, ReplaceState.STAGED, ReplaceState.READY,
        ReplaceState.BACKUP_PRESERVE_PENDING, ReplaceState.BACKUP_PRESERVED, ReplaceState.STAGE_CLEANUP_PENDING,
        ReplaceState.CLEANUP_PENDING, ReplaceState.RECOVERY_REQUIRED,
    )

    def __init__(self, database_path: str | os.PathLike[str], *, clock: Callable[[], float] = time.time):
        self._path = Path(database_path).expanduser().absolute()
        self._clock = clock
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._guard = None
        try:
            if self._path.is_symlink():
                raise ReplaceJournalError("Replace journal database must not be a symlink.")
            if self._path.exists() and not stat.S_ISREG(self._path.lstat().st_mode):
                raise ReplaceJournalError("Replace journal path must be a regular file.")
            self._initialize()
            if os.name != "nt":
                os.chmod(self._path, 0o600)
        except ReplaceJournalError:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise ReplaceJournalError("Replace journal initialization failed; replacement is disabled.") from exc

    @classmethod
    def from_private_state_directory(cls, state_directory):
        """Use the same protected state DB as create, retaining a separate directory guard."""
        from devbridge.windows_private_state import WindowsPrivateStateDirectory
        if not isinstance(state_directory, WindowsPrivateStateDirectory) or state_directory.closed:
            raise TypeError("A live verified WindowsPrivateStateDirectory is required.")
        try:
            journal = cls(state_directory.database_path)
            state_directory.verify_child_file()
        except BaseException:
            state_directory.close()
            raise
        journal._guard = state_directory
        return journal

    def close(self) -> None:
        if self._guard is not None and not self._guard.closed:
            self._guard.close()

    def __enter__(self):
        if self._guard is not None and self._guard.closed:
            raise ReplaceJournalError("Private state-directory guard is closed.")
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def _connect(self):
        if self._guard is not None and self._guard.closed:
            raise ReplaceJournalError("Private state-directory guard is closed.")
        try:
            db = sqlite3.connect(self._path, timeout=5.0, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            return db
        except sqlite3.Error as exc:
            raise ReplaceJournalError("Replace journal storage is unavailable.") from exc

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _initialize(self):
        with self._tx() as db:
            version = int(db.execute("PRAGMA user_version").fetchone()[0])
            if version not in (0, 1):
                raise ReplaceJournalError("Unsupported shared journal schema version.")
            db.execute("""
                CREATE TABLE IF NOT EXISTS replace_transactions (
                    transaction_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    workspace TEXT NOT NULL,
                    relative_path TEXT NOT NULL,
                    parent_path TEXT NOT NULL,
                    target_name TEXT NOT NULL,
                    stage_name TEXT NOT NULL UNIQUE,
                    backup_name TEXT NOT NULL UNIQUE,
                    parent_chain_json TEXT NOT NULL,
                    original_volume INTEGER NOT NULL,
                    original_file_id TEXT NOT NULL,
                    stage_volume INTEGER,
                    stage_file_id TEXT,
                    backup_volume INTEGER,
                    backup_file_id TEXT,
                    old_sha256 TEXT NOT NULL,
                    old_size INTEGER NOT NULL,
                    new_sha256 TEXT NOT NULL,
                    new_size INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    recovery_reason TEXT
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS replace_transaction_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transaction_id TEXT NOT NULL REFERENCES replace_transactions(transaction_id),
                    event TEXT NOT NULL,
                    state TEXT NOT NULL,
                    occurred_at REAL NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_replace_state ON replace_transactions(state)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_replace_events_tx ON replace_transaction_events(transaction_id)")
            # Shared with the create journal: both use schema version 1 and additive tables.
            db.execute("PRAGMA user_version=1")

    @staticmethod
    def _audit(db, txid: str, event: str, state: ReplaceState, now: float, detail: str = ""):
        db.execute(
            "INSERT INTO replace_transaction_events(transaction_id,event,state,occurred_at,detail) VALUES(?,?,?,?,?)",
            (txid, event, state.value, now, detail),
        )

    @staticmethod
    def _record(row: sqlite3.Row) -> ReplaceTransaction:
        try:
            state = ReplaceState(row["state"])
            chain_data = json.loads(row["parent_chain_json"])
            if not isinstance(chain_data, list):
                raise ValueError("parent chain is not a list")
            chain = _parent_chain(tuple(chain_data))
            parents, target = _path(row["relative_path"])
            if target != row["target_name"] or "/".join(parents) != row["parent_path"]:
                raise ValueError("target or parent path mismatch")
            if not _STAGE.fullmatch(row["stage_name"]) or not _BACKUP.fullmatch(row["backup_name"]):
                raise ValueError("invalid stage or backup name")
            if len({row["stage_name"].casefold(), row["backup_name"].casefold(), target.casefold()}) != 3:
                raise ValueError("names are not distinct")
            original = CreateFileIdentity(
                _from_sqlite_u64(int(row["original_volume"])), row["original_file_id"]
            )
            if original.volume_serial != int(chain[-1].split(":", 1)[0], 16):
                raise ValueError("original target is not on the parent volume")
            stage = _optional_identity(row["stage_volume"], row["stage_file_id"])
            backup = _optional_identity(row["backup_volume"], row["backup_file_id"])
            if stage is not None and stage.volume_serial != original.volume_serial:
                raise ValueError("stage identity is on another volume")
            _digest_size(row["old_sha256"], int(row["old_size"]), "old content")
            _digest_size(row["new_sha256"], int(row["new_size"]), "new content")
            _text(row["workspace"], "workspace", MAX_WORKSPACE_CHARS)
            _text(row["transaction_id"], "transaction_id", 128)
            reason = row["recovery_reason"]
            if reason is not None and reason not in {v.value for v in ReplaceReason}:
                raise ValueError("unknown recovery reason")
            if stage is not None and stage == original:
                raise ValueError("stage identity cannot equal the original target identity")
            if state in (ReplaceState.STAGED, ReplaceState.READY, ReplaceState.BACKUP_PRESERVED,
                         ReplaceState.STAGE_CLEANUP_PENDING, ReplaceState.BACKUP_PRESERVE_PENDING,
                         ReplaceState.PUBLISHED,
                         ReplaceState.CLEANUP_PENDING) and stage is None:
                raise ValueError("state requires stage identity")
            if backup is not None and backup != original:
                raise ValueError("backup identity must always equal the exact original target identity")
            if state in (ReplaceState.BACKUP_PRESERVED, ReplaceState.PUBLISHED,
                         ReplaceState.CLEANUP_PENDING) and backup is None:
                raise ValueError("state requires exact original backup identity")
            if state in (ReplaceState.PREPARING, ReplaceState.STAGED, ReplaceState.READY,
                         ReplaceState.BACKUP_PRESERVE_PENDING, ReplaceState.ABORTED,
                         ReplaceState.RESTORED) and backup is not None:
                raise ValueError("backup identity is impossible in this state")
            if state in (ReplaceState.PREPARING, ReplaceState.RESTORED) and stage is not None:
                raise ValueError("This state cannot contain a stage identity")
            if state is ReplaceState.RESTORED and (stage is not None or backup is not None):
                raise ValueError("RESTORED must have no remaining stage or backup identity")
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise ReplaceJournalError("Replace journal record is corrupt; recovery must stop.") from exc
        return ReplaceTransaction(
            row["transaction_id"], state, row["workspace"], row["relative_path"],
            row["parent_path"], row["target_name"], row["stage_name"], row["backup_name"],
            chain, original, stage, backup, row["old_sha256"], int(row["old_size"]),
            row["new_sha256"], int(row["new_size"]), float(row["created_at"]),
            float(row["updated_at"]), row["recovery_reason"],
        )

    def create(
        self, *, workspace: str, relative_path: str, stage_name: str, backup_name: str,
        parent_identity_chain: tuple[str, ...], original_identity: CreateFileIdentity,
        expected_old_sha256: str, expected_old_size_bytes: int,
        expected_new_sha256: str, expected_new_size_bytes: int,
    ) -> ReplaceTransaction:
        _text(workspace, "workspace", MAX_WORKSPACE_CHARS)
        parents, target = _path(relative_path)
        _parent_chain(parent_identity_chain)
        _identity(original_identity, "original_identity", required=True)
        _digest_size(expected_old_sha256, expected_old_size_bytes, "old content")
        _digest_size(expected_new_sha256, expected_new_size_bytes, "new content")
        if not _STAGE.fullmatch(stage_name) or not _BACKUP.fullmatch(backup_name):
            raise ValueError("stage_name or backup_name is invalid.")
        if len({target.casefold(), stage_name.casefold(), backup_name.casefold()}) != 3:
            raise ValueError("target, stage and backup names must be distinct, including case-insensitive collisions.")
        expected_volume = int(parent_identity_chain[-1].split(":", 1)[0], 16)
        if original_identity.volume_serial != expected_volume:
            raise ReplaceJournalConflict("Original target is not on the parent directory volume.")
        now = float(self._clock())
        txid = secrets.token_urlsafe(32)
        try:
            with self._tx() as db:
                total = db.execute("SELECT COUNT(*) FROM replace_transactions").fetchone()[0]
                active = db.execute(
                    "SELECT COUNT(*) FROM replace_transactions WHERE state IN ("
                    + ",".join("?" for _ in self._ACTIVE) + ")",
                    tuple(s.value for s in self._ACTIVE),
                ).fetchone()[0]
                if total >= MAX_RECORDS or active >= MAX_ACTIVE:
                    raise ReplaceJournalConflict("Replace journal capacity reached; operator review is required.")
                db.execute("""
                    INSERT INTO replace_transactions (
                        transaction_id,state,workspace,relative_path,parent_path,target_name,
                        stage_name,backup_name,parent_chain_json,original_volume,original_file_id,
                        old_sha256,old_size,new_sha256,new_size,created_at,updated_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    txid, ReplaceState.PREPARING.value, workspace, relative_path, "/".join(parents),
                    target, stage_name, backup_name,
                    json.dumps(list(parent_identity_chain), separators=(",", ":")),
                    _to_sqlite_u64(original_identity.volume_serial), original_identity.file_id_hex,
                    expected_old_sha256, expected_old_size_bytes, expected_new_sha256,
                    expected_new_size_bytes, now, now,
                ))
                self._audit(db, txid, "intent_recorded", ReplaceState.PREPARING, now)
                row = db.execute("SELECT * FROM replace_transactions WHERE transaction_id=?", (txid,)).fetchone()
            return self._record(row)
        except ReplaceJournalConflict:
            raise
        except sqlite3.IntegrityError as exc:
            raise ReplaceJournalConflict("Transaction, stage, or backup name is already in use.") from exc
        except sqlite3.Error as exc:
            raise ReplaceJournalError("Could not persist replace intent.") from exc

    def get(self, transaction_id: str) -> ReplaceTransaction:
        _text(transaction_id, "transaction_id", 128)
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM replace_transactions WHERE transaction_id=?", (transaction_id,)).fetchone()
        finally:
            db.close()
        if row is None:
            raise ReplaceJournalConflict("Replace transaction does not exist.")
        return self._record(row)

    def list_recovery_candidates(self, *, limit: int = MAX_ACTIVE) -> tuple[ReplaceTransaction, ...]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_ACTIVE:
            raise ValueError("limit is outside the supported range.")
        states = (ReplaceState.PREPARING, ReplaceState.STAGED, ReplaceState.READY,
                  ReplaceState.BACKUP_PRESERVE_PENDING, ReplaceState.BACKUP_PRESERVED,
                  ReplaceState.STAGE_CLEANUP_PENDING,
                  ReplaceState.CLEANUP_PENDING, ReplaceState.RECOVERY_REQUIRED)
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT * FROM replace_transactions WHERE state IN ("
                + ",".join("?" for _ in states) + ") ORDER BY created_at LIMIT ?",
                (*[s.value for s in states], limit),
            ).fetchall()
        finally:
            db.close()
        return tuple(self._record(row) for row in rows)

    def mark_stage_created(self, transaction_id: str, *, stage_identity: CreateFileIdentity):
        record = self.get(transaction_id)
        _identity(stage_identity, "stage_identity", required=True)
        if record.state is not ReplaceState.PREPARING:
            raise ReplaceJournalConflict("Only PREPARING can bind a stage identity.")
        if stage_identity.volume_serial != record.original_identity.volume_serial:
            raise ReplaceJournalConflict("Stage is not on the original target volume.")
        if stage_identity == record.original_identity:
            raise ReplaceJournalConflict("Stage HANDLE must not identify the original target.")
        return self._transition(
            transaction_id, (ReplaceState.PREPARING,), ReplaceState.STAGED,
            "stage_identity_bound", {"stage_volume": _to_sqlite_u64(stage_identity.volume_serial),
                                     "stage_file_id": stage_identity.file_id_hex,
                                     "recovery_reason": None},
        )

    def mark_ready(self, transaction_id: str, *, stage_identity: CreateFileIdentity,
                   observed_sha256: str, observed_size_bytes: int):
        _digest_size(observed_sha256, observed_size_bytes, "observed new content")
        _identity(stage_identity, "stage_identity", required=True)
        record = self.get(transaction_id)
        if record.state is not ReplaceState.STAGED or record.stage_identity != stage_identity:
            raise ReplaceJournalConflict("READY requires the exact journalled stage identity.")
        if (observed_sha256, observed_size_bytes) != (record.expected_new_sha256, record.expected_new_size_bytes):
            raise ReplaceJournalConflict("Staged content differs from the approved replacement.")
        return self._transition(
            transaction_id, (ReplaceState.STAGED,), ReplaceState.READY,
            "stage_readback_verified", {"recovery_reason": None},
        )

    def mark_backup_preserve_pending(self, transaction_id: str, *, stage_identity: CreateFileIdentity):
        _identity(stage_identity, "stage_identity", required=True)
        record = self.get(transaction_id)
        if record.state is not ReplaceState.READY:
            raise ReplaceJournalConflict("Only READY can begin preserving the original backup.")
        if stage_identity != record.stage_identity:
            raise ReplaceJournalConflict("Backup-preserve intent must bind the exact ready stage identity.")
        return self._transition(
            transaction_id,
            (ReplaceState.READY,),
            ReplaceState.BACKUP_PRESERVE_PENDING,
            "original_backup_preserve_intent_recorded",
            {"recovery_reason": None},
        )

    def mark_backup_preserved(self, transaction_id: str, *, backup_identity: CreateFileIdentity,
                              observed_old_sha256: str, observed_old_size_bytes: int,
                              target_absence_confirmed: bool):
        _digest_size(observed_old_sha256, observed_old_size_bytes, "observed backup content")
        record = self.get(transaction_id)
        _identity(backup_identity, "backup_identity", required=True)
        if (observed_old_sha256, observed_old_size_bytes) != (record.expected_old_sha256, record.expected_old_size_bytes):
            raise ReplaceJournalConflict("Preserved backup content differs from the original target.")
        if record.state not in (ReplaceState.READY, ReplaceState.BACKUP_PRESERVE_PENDING):
            raise ReplaceJournalConflict("Only READY or BACKUP_PRESERVE_PENDING can preserve the original backup.")
        if backup_identity != record.original_identity:
            raise ReplaceJournalConflict("Backup HANDLE does not identify the exact original target.")
        if target_absence_confirmed is not True:
            raise ValueError("Target absence must be confirmed through the held parent HANDLE.")
        return self._transition(
            transaction_id, (record.state,), ReplaceState.BACKUP_PRESERVED,
            "original_backup_identity_verified",
            {"backup_volume": _to_sqlite_u64(backup_identity.volume_serial),
             "backup_file_id": backup_identity.file_id_hex, "recovery_reason": None},
        )

    def mark_published(self, transaction_id: str, *, published_identity: CreateFileIdentity,
                       observed_sha256: str, observed_size_bytes: int):
        _digest_size(observed_sha256, observed_size_bytes, "published new content")
        _identity(published_identity, "published_identity", required=True)
        record = self.get(transaction_id)
        if record.state is not ReplaceState.BACKUP_PRESERVED:
            raise ReplaceJournalConflict("Only BACKUP_PRESERVED can become PUBLISHED.")
        if published_identity != record.stage_identity:
            raise ReplaceJournalConflict("Published target is not the exact staged file identity.")
        if (observed_sha256, observed_size_bytes) != (record.expected_new_sha256, record.expected_new_size_bytes):
            raise ReplaceJournalConflict("Published target content differs from approved content.")
        return self._transition(
            transaction_id, (ReplaceState.BACKUP_PRESERVED,), ReplaceState.PUBLISHED,
            "published_target_verified", {"recovery_reason": None},
        )

    def mark_stage_cleanup_pending(self, transaction_id: str, *, stage_identity: CreateFileIdentity):
        _identity(stage_identity, "stage_identity", required=True)
        record = self.get(transaction_id)
        if record.state not in (
            ReplaceState.STAGED, ReplaceState.READY, ReplaceState.BACKUP_PRESERVE_PENDING,
            ReplaceState.BACKUP_PRESERVED
        ):
            raise ReplaceJournalConflict("Only STAGED, READY, BACKUP_PRESERVE_PENDING or BACKUP_PRESERVED can enter stage cleanup.")
        if stage_identity != record.stage_identity:
            raise ReplaceJournalConflict("Cleanup intent must bind the exact journalled stage identity.")
        return self._transition(
            transaction_id,
            (record.state,),
            ReplaceState.STAGE_CLEANUP_PENDING,
            "exact_stage_cleanup_authorized",
            {"recovery_reason": None},
        )

    def mark_restored(
        self,
        transaction_id: str,
        *,
        restored_target_identity: CreateFileIdentity,
        observed_old_sha256: str,
        observed_old_size_bytes: int,
        backup_absence_confirmed: bool,
        stage_absence_confirmed: bool,
    ):
        _identity(restored_target_identity, "restored_target_identity", required=True)
        _digest_size(observed_old_sha256, observed_old_size_bytes, "observed restored content")
        record = self.get(transaction_id)
        if record.state not in (ReplaceState.BACKUP_PRESERVED, ReplaceState.STAGE_CLEANUP_PENDING):
            raise ReplaceJournalConflict("Only BACKUP_PRESERVED or STAGE_CLEANUP_PENDING can become RESTORED.")
        if restored_target_identity != record.original_identity:
            raise ReplaceJournalConflict("Restored target is not the exact original file identity.")
        if (observed_old_sha256, observed_old_size_bytes) != (
            record.expected_old_sha256, record.expected_old_size_bytes
        ):
            raise ReplaceJournalConflict("Restored target content differs from the original.")
        if backup_absence_confirmed is not True or stage_absence_confirmed is not True:
            raise ValueError("Both backup and stage absence must be confirmed before RESTORED.")
        return self._transition(
            transaction_id,
            (record.state,),
            ReplaceState.RESTORED,
            "original_restored_and_verified",
            {
                "stage_volume": None,
                "stage_file_id": None,
                "backup_volume": None,
                "backup_file_id": None,
                "recovery_reason": None,
            },
        )

    def mark_cleanup_pending(self, transaction_id: str):
        record = self.get(transaction_id)
        if record.state is not ReplaceState.PUBLISHED:
            raise ReplaceJournalConflict("Only PUBLISHED can enter CLEANUP_PENDING.")
        return self._transition(
            transaction_id, (ReplaceState.PUBLISHED,), ReplaceState.CLEANUP_PENDING,
            "backup_retention_review_required", {"recovery_reason": None},
        )

    def mark_aborted(self, transaction_id: str, *, original_identity: CreateFileIdentity,
                     observed_old_sha256: str, observed_old_size_bytes: int,
                     target_absence_confirmed: bool = False, stage_cleanup_identity: CreateFileIdentity | None = None,
                     stage_absence_confirmed: bool = False):
        _digest_size(observed_old_sha256, observed_old_size_bytes, "observed old content")
        record = self.get(transaction_id)
        if (observed_old_sha256, observed_old_size_bytes) != (record.expected_old_sha256, record.expected_old_size_bytes):
            raise ReplaceJournalConflict("Original target content changed.")
        if original_identity != record.original_identity:
            raise ReplaceJournalConflict("Original target identity changed.")
        if target_absence_confirmed is not False:
            raise ValueError("Original target must be confirmed present for pre-backup abort.")
        if record.state is ReplaceState.PREPARING:
            if original_identity != record.original_identity:
                raise ReplaceJournalConflict("Original target identity changed.")
            if target_absence_confirmed is not False:
                raise ValueError("Original target must still exist for PREPARING abort.")
            if stage_cleanup_identity is not None or stage_absence_confirmed:
                raise ValueError("PREPARING cannot have a stage cleanup identity or stage absence claim.")
            expected = (ReplaceState.PREPARING,)
        elif record.state in (ReplaceState.STAGED, ReplaceState.READY, ReplaceState.BACKUP_PRESERVE_PENDING, ReplaceState.STAGE_CLEANUP_PENDING):
            if original_identity != record.original_identity:
                raise ReplaceJournalConflict("Original target identity changed.")
            if record.backup_identity is not None:
                raise ReplaceJournalConflict("A transaction with a preserved backup cannot be aborted.")
            if stage_cleanup_identity != record.stage_identity:
                raise ReplaceJournalConflict("Abort requires cleanup of the exact staged HANDLE.")
            if stage_absence_confirmed is not True:
                raise ValueError("Stage absence must be confirmed after exact-HANDLE cleanup.")
            if target_absence_confirmed is not False:
                raise ValueError("Original target must still exist for pre-backup abort.")
            expected = (record.state,)
        else:
            raise ReplaceJournalConflict("Abort is allowed only before backup preservation.")
        return self._transition(
            transaction_id, expected, ReplaceState.ABORTED, "aborted_before_backup",
            {"recovery_reason": None},
        )

    def mark_recovery_required(self, transaction_id: str, *, reason: ReplaceReason):
        if not isinstance(reason, ReplaceReason):
            raise ValueError("A known ReplaceReason is required.")
        record = self.get(transaction_id)
        if record.state in (ReplaceState.ABORTED, ReplaceState.CLEANUP_PENDING, ReplaceState.RECOVERY_REQUIRED):
            raise ReplaceJournalConflict("This transaction state cannot be reclassified automatically.")
        return self._transition(
            transaction_id, (record.state,), ReplaceState.RECOVERY_REQUIRED,
            "recovery_required", {"recovery_reason": reason.value},
        )

    def _transition(self, txid: str, expected: tuple[ReplaceState, ...], target: ReplaceState,
                    event: str, update: dict[str, object]):
        _text(txid, "transaction_id", 128)
        allowed = {"stage_volume", "stage_file_id", "backup_volume", "backup_file_id", "recovery_reason"}
        if set(update) - allowed:
            raise ValueError("Unsupported replace journal update field.")
        now = float(self._clock())
        assignments = ["state=?", "updated_at=?"] + [f"{key}=?" for key in update]
        values = [target.value, now, *update.values(), txid, *[s.value for s in expected]]
        with self._tx() as db:
            cursor = db.execute(
                f"UPDATE replace_transactions SET {','.join(assignments)} WHERE transaction_id=? AND state IN ("
                + ",".join("?" for _ in expected) + ")",
                values,
            )
            if cursor.rowcount != 1:
                row = db.execute("SELECT state FROM replace_transactions WHERE transaction_id=?", (txid,)).fetchone()
                if row is None:
                    raise ReplaceJournalConflict("Replace transaction does not exist.")
                raise ReplaceJournalConflict(f"Invalid transition from {row['state']} to {target.value}.")
            self._audit(db, txid, event, target, now, event)
            row = db.execute("SELECT * FROM replace_transactions WHERE transaction_id=?", (txid,)).fetchone()
        return self._record(row)

    def audit_events(self, transaction_id: str) -> tuple[dict[str, object], ...]:
        _text(transaction_id, "transaction_id", 128)
        db = self._connect()
        try:
            rows = db.execute(
                "SELECT event,state,occurred_at,detail FROM replace_transaction_events WHERE transaction_id=? ORDER BY event_id",
                (transaction_id,),
            ).fetchall()
        finally:
            db.close()
        if not rows:
            self.get(transaction_id)
            return ()
        return tuple({"event": r["event"], "state": r["state"], "occurred_at": float(r["occurred_at"]),
                      "detail": r["detail"]} for r in rows)


def _optional_identity(volume, file_id):
    if (volume is None) != (file_id is None):
        raise ValueError("partial file identity")
    return CreateFileIdentity(_from_sqlite_u64(int(volume)), file_id) if volume is not None else None


def _to_sqlite_u64(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("volume serial must be an unsigned 64-bit integer.")
    return value if value <= 0x7FFFFFFFFFFFFFFF else value - 0x10000000000000000


def _from_sqlite_u64(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not -0x8000000000000000 <= value <= 0x7FFFFFFFFFFFFFFF:
        raise ValueError("stored volume serial is outside SQLite's signed 64-bit range.")
    return value if value >= 0 else value + 0x10000000000000000
