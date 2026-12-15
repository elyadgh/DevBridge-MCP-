"""Bounded, fail-closed journal for interrupted create-only transactions.

This module records recovery facts only. It never creates, deletes, renames, or
replays filesystem operations and must not be treated as a recovery executor.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


MAX_ACTIVE_TRANSACTIONS = 256
MAX_TOTAL_TRANSACTIONS = 4096
MAX_PARENT_DEPTH = 64
MAX_IDENTITY_LENGTH = 256
MAX_NOTE_LENGTH = 96
STAGE_PREFIX = ".__devbridge_stage__"
_STAGE_PATTERN = re.compile(r"^\.__devbridge_stage__[0-9a-f]{32}$")


class CreateJournalError(RuntimeError):
    """Journal persistence or validation failed; callers must fail closed."""


class CreateTransactionState(str, Enum):
    PREPARED = "prepared"
    STAGE_IDENTIFIED = "stage_identified"
    PUBLISHED = "published"
    RECOVERY_REQUIRED = "recovery_required"


@dataclass(frozen=True, slots=True)
class CreateTransaction:
    transaction_id: str
    workspace: str
    parent_identity_chain: tuple[str, ...]
    stage_name: str
    target_name: str
    content_sha256: str
    content_size: int
    state: CreateTransactionState
    created_at: float
    updated_at: float
    stage_identity: str | None
    note: str


class CreateTransactionJournal:
    """Persist bounded create intent and classify interrupted transactions.

    PREPARED is persisted before a stage object may be created. STAGE_IDENTIFIED
    records the exact handle-derived object identity. PUBLISHED records that the
    same identity was published under the final name. On startup, nonterminal
    records are marked RECOVERY_REQUIRED; no filesystem action is attempted.
    """

    def __init__(self, path: str | Path, *, clock=time.time) -> None:
        self._path = Path(path)
        self._clock = clock
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._connection() as connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS create_transactions (
                        transaction_id TEXT PRIMARY KEY,
                        workspace TEXT NOT NULL,
                        parent_identity_chain TEXT NOT NULL,
                        stage_name TEXT NOT NULL UNIQUE,
                        target_name TEXT NOT NULL,
                        content_sha256 TEXT NOT NULL,
                        content_size INTEGER NOT NULL,
                        state TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        stage_identity TEXT,
                        note TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS create_transaction_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        transaction_id TEXT NOT NULL,
                        event TEXT NOT NULL,
                        occurred_at REAL NOT NULL,
                        detail TEXT NOT NULL DEFAULT '',
                        FOREIGN KEY(transaction_id)
                            REFERENCES create_transactions(transaction_id)
                    )
                    """
                )
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version not in (0, 1):
                    raise CreateJournalError("Unsupported create journal schema version.")
                connection.execute("PRAGMA user_version = 1")
                now = self._clock()
                interrupted = connection.execute(
                    "SELECT transaction_id FROM create_transactions "
                    "WHERE state IN (?, ?)",
                    (
                        CreateTransactionState.PREPARED.value,
                        CreateTransactionState.STAGE_IDENTIFIED.value,
                    ),
                ).fetchall()
                connection.execute(
                    "UPDATE create_transactions SET state = ?, updated_at = ?, "
                    "note = ? WHERE state IN (?, ?)",
                    (
                        CreateTransactionState.RECOVERY_REQUIRED.value,
                        now,
                        "process_interrupted",
                        CreateTransactionState.PREPARED.value,
                        CreateTransactionState.STAGE_IDENTIFIED.value,
                    ),
                )
                for row in interrupted:
                    self._event(
                        connection, row["transaction_id"], "recovery_required",
                        now, "process_interrupted",
                    )
        except CreateJournalError:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise CreateJournalError(
                "Create transaction journal initialization failed; creation must remain disabled."
            ) from exc
        if os.name != "nt":
            try:
                os.chmod(self._path, 0o600)
            except OSError as exc:
                raise CreateJournalError("Could not restrict create journal permissions.") from exc

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
            if connection.in_transaction:
                connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=2.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 2000")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    @staticmethod
    def _event(
        connection: sqlite3.Connection,
        transaction_id: str,
        event: str,
        occurred_at: float,
        detail: str = "",
    ) -> None:
        connection.execute(
            "INSERT INTO create_transaction_events "
            "(transaction_id, event, occurred_at, detail) VALUES (?, ?, ?, ?)",
            (transaction_id, event, occurred_at, detail),
        )

    @staticmethod
    def _require_text(value: str, field: str, limit: int = MAX_IDENTITY_LENGTH) -> None:
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > limit
            or any(ord(char) < 0x20 for char in value)
        ):
            raise ValueError(f"{field} must be a non-empty bounded string.")

    @classmethod
    def _require_component(cls, value: str, field: str) -> None:
        cls._require_text(value, field, 255)
        if (
            value in {".", ".."}
            or any(char in value for char in ("/", "\\", ":", "\x00"))
            or value.endswith((".", " "))
        ):
            raise ValueError(f"{field} is not a safe single path component.")
        stem = value.split(".", 1)[0].upper()
        if stem in {
            "CON", "PRN", "AUX", "NUL",
            *(f"COM{i}" for i in range(1, 10)),
            *(f"LPT{i}" for i in range(1, 10)),
        }:
            raise ValueError(f"{field} uses a reserved Windows device name.")

    @classmethod
    def _record(cls, row: sqlite3.Row) -> CreateTransaction:
        try:
            chain = json.loads(row["parent_identity_chain"])
            state = CreateTransactionState(row["state"])
            transaction_id = row["transaction_id"]
            workspace = row["workspace"]
            stage_name = row["stage_name"]
            target_name = row["target_name"]
            content_sha256 = row["content_sha256"]
            content_size = row["content_size"]
            stage_identity = row["stage_identity"]
            created_at = float(row["created_at"])
            updated_at = float(row["updated_at"])
            note = row["note"]
        except (IndexError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise CreateJournalError("Create journal record is corrupt; refusing recovery.") from exc
        if (
            not isinstance(chain, list)
            or not chain
            or len(chain) > MAX_PARENT_DEPTH
            or not all(isinstance(item, str) and item for item in chain)
        ):
            raise CreateJournalError("Create journal identity chain is corrupt.")
        try:
            cls._require_text(transaction_id, "transaction_id", 128)
            cls._require_text(workspace, "workspace")
            cls._require_component(target_name, "target_name")
            if not isinstance(stage_name, str) or not _STAGE_PATTERN.fullmatch(stage_name):
                raise ValueError("Invalid staging name.")
            for identity in chain:
                cls._require_text(identity, "parent identity")
            if (
                not isinstance(content_sha256, str)
                or not re.fullmatch(r"[0-9a-f]{64}", content_sha256)
                or not isinstance(content_size, int)
                or isinstance(content_size, bool)
                or not 0 <= content_size <= 8 * 1024
            ):
                raise ValueError("Invalid approved content binding.")
            if stage_identity is not None:
                cls._require_text(stage_identity, "stage identity")
            if state in (
                CreateTransactionState.STAGE_IDENTIFIED,
                CreateTransactionState.PUBLISHED,
            ) and stage_identity is None:
                raise ValueError("Identified/published transaction has no staged identity.")
            if state is CreateTransactionState.PREPARED and stage_identity is not None:
                raise ValueError("Prepared transaction unexpectedly has a stage identity.")
            if not isinstance(note, str):
                raise ValueError("Invalid journal note.")
            if note:
                cls._require_text(note, "note", MAX_NOTE_LENGTH)
            if not math.isfinite(created_at) or not math.isfinite(updated_at):
                raise ValueError("Invalid journal timestamps.")
        except (TypeError, ValueError) as exc:
            raise CreateJournalError("Create journal record failed integrity validation.") from exc
        return CreateTransaction(
            transaction_id=transaction_id,
            workspace=workspace,
            parent_identity_chain=tuple(chain),
            stage_name=stage_name,
            target_name=target_name,
            content_sha256=content_sha256,
            content_size=content_size,
            state=state,
            created_at=created_at,
            updated_at=updated_at,
            stage_identity=stage_identity,
            note=note,
        )

    def begin(
        self,
        *,
        workspace: str,
        parent_identity_chain: tuple[str, ...],
        stage_name: str,
        target_name: str,
        content: bytes,
    ) -> CreateTransaction:
        self._require_text(workspace, "workspace")
        if (
            not isinstance(parent_identity_chain, tuple)
            or not parent_identity_chain
            or len(parent_identity_chain) > MAX_PARENT_DEPTH
        ):
            raise ValueError("A bounded parent identity chain is required.")
        for identity in parent_identity_chain:
            self._require_text(identity, "parent identity")
        self._require_component(target_name, "target_name")
        if not isinstance(content, bytes) or len(content) > 8 * 1024 or b"\x00" in content:
            raise ValueError("Approved content must be bounded UTF-8 text bytes.")
        try:
            content.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("Approved content must be strict UTF-8.") from exc
        content_sha256 = hashlib.sha256(content).hexdigest()
        content_size = len(content)
        if not isinstance(stage_name, str) or not _STAGE_PATTERN.fullmatch(stage_name):
            raise ValueError("stage_name must be a random DevBridge staging name.")
        now = self._clock()
        transaction_id = secrets.token_urlsafe(24)
        chain_json = json.dumps(parent_identity_chain, ensure_ascii=True, separators=(",", ":"))
        try:
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                total = connection.execute(
                    "SELECT COUNT(*) FROM create_transactions"
                ).fetchone()[0]
                if total >= MAX_TOTAL_TRANSACTIONS:
                    raise CreateJournalError("Create journal lifetime record limit reached.")
                active = connection.execute(
                    "SELECT COUNT(*) FROM create_transactions WHERE state IN (?, ?, ?)",
                    (
                        CreateTransactionState.PREPARED.value,
                        CreateTransactionState.STAGE_IDENTIFIED.value,
                        CreateTransactionState.RECOVERY_REQUIRED.value,
                    ),
                ).fetchone()[0]
                if active >= MAX_ACTIVE_TRANSACTIONS:
                    raise CreateJournalError("Create journal active-transaction limit reached.")
                connection.execute(
                    "INSERT INTO create_transactions "
                    "(transaction_id, workspace, parent_identity_chain, stage_name, "
                    "target_name, content_sha256, content_size, state, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        transaction_id, workspace, chain_json, stage_name, target_name,
                        content_sha256, content_size, CreateTransactionState.PREPARED.value, now, now,
                    ),
                )
                self._event(connection, transaction_id, "prepared", now)
                row = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
                connection.commit()
            return self._record(row)
        except CreateJournalError:
            raise
        except sqlite3.IntegrityError as exc:
            raise CreateJournalError("Duplicate staging name or transaction identifier.") from exc
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not persist create transaction intent.") from exc

    def record_stage_identity(self, transaction_id: str, identity: str) -> CreateTransaction:
        self._require_text(transaction_id, "transaction_id", 128)
        self._require_text(identity, "stage identity")
        return self._transition(
            transaction_id,
            expected=CreateTransactionState.PREPARED,
            target=CreateTransactionState.STAGE_IDENTIFIED,
            identity=identity,
            event="stage_identified",
        )

    def mark_published(self, transaction_id: str, identity: str) -> CreateTransaction:
        self._require_text(transaction_id, "transaction_id", 128)
        self._require_text(identity, "published identity")
        try:
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
                if row is None:
                    raise CreateJournalError("Unknown create transaction.")
                if row["state"] != CreateTransactionState.STAGE_IDENTIFIED.value:
                    raise CreateJournalError("Only an identified stage can be published.")
                if row["stage_identity"] != identity:
                    raise CreateJournalError("Published identity does not match the staged object.")
                now = self._clock()
                connection.execute(
                    "UPDATE create_transactions SET state = ?, updated_at = ?, note = '' "
                    "WHERE transaction_id = ? AND state = ?",
                    (
                        CreateTransactionState.PUBLISHED.value, now, transaction_id,
                        CreateTransactionState.STAGE_IDENTIFIED.value,
                    ),
                )
                self._event(connection, transaction_id, "published", now)
                updated = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
                connection.commit()
            return self._record(updated)
        except CreateJournalError:
            raise
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not persist published create transaction.") from exc

    def _transition(
        self,
        transaction_id: str,
        *,
        expected: CreateTransactionState,
        target: CreateTransactionState,
        identity: str,
        event: str,
    ) -> CreateTransaction:
        try:
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
                if row is None:
                    raise CreateJournalError("Unknown create transaction.")
                if row["state"] != expected.value:
                    raise CreateJournalError("Create transaction is not in the required state.")
                now = self._clock()
                connection.execute(
                    "UPDATE create_transactions SET state = ?, stage_identity = ?, "
                    "updated_at = ? WHERE transaction_id = ? AND state = ?",
                    (target.value, identity, now, transaction_id, expected.value),
                )
                self._event(connection, transaction_id, event, now)
                updated = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
                connection.commit()
            return self._record(updated)
        except CreateJournalError:
            raise
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not update create transaction.") from exc

    def get(self, transaction_id: str) -> CreateTransaction:
        self._require_text(transaction_id, "transaction_id", 128)
        try:
            with self._connection() as connection:
                row = connection.execute(
                    "SELECT * FROM create_transactions WHERE transaction_id = ?",
                    (transaction_id,),
                ).fetchone()
            if row is None:
                raise CreateJournalError("Unknown create transaction.")
            return self._record(row)
        except CreateJournalError:
            raise
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not read create transaction.") from exc

    def recovery_candidates(self) -> list[CreateTransaction]:
        """Return facts requiring manual/adapter reconciliation; never mutate files."""
        try:
            with self._connection() as connection:
                rows = connection.execute(
                    "SELECT * FROM create_transactions WHERE state = ? "
                    "ORDER BY created_at, transaction_id",
                    (CreateTransactionState.RECOVERY_REQUIRED.value,),
                ).fetchall()
            return [self._record(row) for row in rows]
        except (sqlite3.Error, CreateJournalError) as exc:
            raise CreateJournalError("Could not enumerate recovery candidates.") from exc

    def events(self, transaction_id: str) -> list[dict[str, object]]:
        self._require_text(transaction_id, "transaction_id", 128)
        try:
            with self._connection() as connection:
                rows = connection.execute(
                    "SELECT event, occurred_at, detail FROM create_transaction_events "
                    "WHERE transaction_id = ? ORDER BY id",
                    (transaction_id,),
                ).fetchall()
            return [dict(row) for row in rows]
        except sqlite3.Error as exc:
            raise CreateJournalError("Could not read create transaction events.") from exc
