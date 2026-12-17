"""Protected persistence for future server-managed remote clients.

The store persists only credential digests. Local credential generation and
operator provisioning are implemented separately; transport authentication,
sessions, and MCP integration remain future work.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Callable, Iterable, Iterator, Mapping

from devbridge.authorization import WorkspaceOperation


SCHEMA_VERSION = 1
_DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
MAX_IDENTIFIER_LENGTH = 128
MAX_LABEL_LENGTH = 128


class ClientRegistryStoreError(RuntimeError):
    """Client registry persistence is unavailable or corrupt; callers fail closed."""


class ClientRegistryConflict(RuntimeError):
    """A client or credential is missing, disabled, revoked, or conflicts with state."""


class ClientStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"


@dataclass(frozen=True, slots=True)
class ClientRecord:
    client_id: str
    display_label: str
    status: ClientStatus
    created_at: float
    disabled_at: float | None


@dataclass(frozen=True, slots=True)
class ClientCredentialRecord:
    credential_id: str
    client_id: str
    secret_digest: str
    created_at: float
    expires_at: float | None
    revoked_at: float | None


@dataclass(frozen=True, slots=True)
class WorkspaceGrantRecord:
    client_id: str
    workspace: str
    operations: tuple[str, ...]


class ClientRegistryStore:
    """Versioned SQLite store for client identities, credential digests and grants.

    The database path must be inside protected application state in production.
    Tests may supply a temporary path. No credential plaintext is accepted or stored.
    """

    def __init__(
        self,
        database_path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._path = Path(database_path).expanduser().absolute()
        self._clock = clock
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if self._path.exists() and self._path.is_symlink():
            raise ClientRegistryStoreError("Client registry database must not be a symbolic link.")
        self._initialize()

    @classmethod
    def from_private_state_directory(cls, state_directory) -> ClientRegistryStore:
        """Open clients.sqlite3 under the verified Windows private-state HANDLE guard."""
        from devbridge.windows_private_state import WindowsPrivateStateDirectory

        if not isinstance(state_directory, WindowsPrivateStateDirectory):
            raise TypeError("state_directory must be a verified WindowsPrivateStateDirectory.")
        if state_directory.closed:
            raise ClientRegistryStoreError("Private Windows state-directory guard is closed.")
        try:
            store = cls(state_directory.path_for("clients.sqlite3"))
            state_directory.verify_child_file("clients.sqlite3")
        except BaseException:
            state_directory.close()
            raise
        store._state_directory_guard = state_directory
        return store

    def close(self) -> None:
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and not guard.closed:
            guard.close()

    def __enter__(self) -> ClientRegistryStore:
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and guard.closed:
            raise ClientRegistryStoreError("Private Windows state-directory guard is closed.")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def _connect(self) -> sqlite3.Connection:
        guard = getattr(self, "_state_directory_guard", None)
        if guard is not None and guard.closed:
            raise ClientRegistryStoreError("Private Windows state-directory guard is closed.")
        try:
            connection = sqlite3.connect(self._path, timeout=5.0, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 5000")
            connection.execute("PRAGMA synchronous = FULL")
            return connection
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Client registry database is unavailable.") from exc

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
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version not in (0, SCHEMA_VERSION):
                    raise ClientRegistryStoreError(
                        "Unsupported client registry database schema version."
                    )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS clients (
                        client_id TEXT PRIMARY KEY,
                        display_label TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
                        created_at REAL NOT NULL,
                        disabled_at REAL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS client_credentials (
                        credential_id TEXT PRIMARY KEY,
                        client_id TEXT NOT NULL REFERENCES clients(client_id),
                        secret_digest TEXT NOT NULL UNIQUE CHECK (length(secret_digest) = 64),
                        created_at REAL NOT NULL,
                        expires_at REAL,
                        revoked_at REAL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS one_unrevoked_credential_per_client
                    ON client_credentials(client_id) WHERE revoked_at IS NULL
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS client_workspace_grants (
                        client_id TEXT NOT NULL REFERENCES clients(client_id),
                        workspace TEXT NOT NULL,
                        operations_json TEXT NOT NULL,
                        PRIMARY KEY (client_id, workspace)
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS client_registry_audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        actor TEXT NOT NULL,
                        target_client_id TEXT NOT NULL,
                        event TEXT NOT NULL,
                        occurred_at REAL NOT NULL,
                        detail TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except ClientRegistryStoreError:
            raise
        except (sqlite3.Error, OSError) as exc:
            raise ClientRegistryStoreError(
                "Client registry initialization failed; remote client access remains disabled."
            ) from exc
        if os.name != "nt":
            try:
                os.chmod(self._path, 0o600)
            except OSError as exc:
                raise ClientRegistryStoreError(
                    "Could not restrict client registry database permissions."
                ) from exc

    @staticmethod
    def _require_text(value: str, field: str, limit: int = MAX_IDENTIFIER_LENGTH) -> None:
        if (
            not isinstance(value, str)
            or not value
            or value != value.strip()
            or len(value) > limit
            or any(ord(char) < 0x20 for char in value)
        ):
            raise ValueError(f"{field} must be a non-empty bounded string.")

    @staticmethod
    def _record_client(row: sqlite3.Row) -> ClientRecord:
        try:
            status = ClientStatus(row["status"])
        except ValueError as exc:
            raise ClientRegistryStoreError("Client status is corrupt; refusing to use it.") from exc
        return ClientRecord(
            client_id=row["client_id"],
            display_label=row["display_label"],
            status=status,
            created_at=row["created_at"],
            disabled_at=row["disabled_at"],
        )

    @staticmethod
    def _record_credential(row: sqlite3.Row) -> ClientCredentialRecord:
        digest = row["secret_digest"]
        if not isinstance(digest, str) or not _DIGEST_PATTERN.fullmatch(digest):
            raise ClientRegistryStoreError("Credential digest is corrupt; refusing to use it.")
        return ClientCredentialRecord(
            credential_id=row["credential_id"],
            client_id=row["client_id"],
            secret_digest=digest,
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            revoked_at=row["revoked_at"],
        )

    @staticmethod
    def _audit(
        connection: sqlite3.Connection,
        target_client_id: str,
        event: str,
        occurred_at: float,
        detail: str = "",
    ) -> None:
        connection.execute(
            """
            INSERT INTO client_registry_audit
                (actor, target_client_id, event, occurred_at, detail)
            VALUES ('local-operator', ?, ?, ?, ?)
            """,
            (target_client_id, event, occurred_at, detail),
        )

    @staticmethod
    def _validate_expiry(expires_at: float | None, now: float) -> None:
        if expires_at is None:
            return
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            raise ValueError("expires_at must be a finite future timestamp or None.")
        try:
            finite = math.isfinite(expires_at)
        except OverflowError:
            finite = False
        if not finite or expires_at <= now:
            raise ValueError("expires_at must be a finite future timestamp or None.")

    def provision_client(
        self,
        *,
        client_id: str,
        display_label: str,
        credential_id: str,
        secret_digest: str,
        expires_at: float | None,
    ) -> tuple[ClientRecord, ClientCredentialRecord]:
        """Create a client and its first digest-only credential in one transaction."""
        self._require_text(client_id, "client_id")
        self._require_text(credential_id, "credential_id")
        if (
            not isinstance(display_label, str)
            or len(display_label) > MAX_LABEL_LENGTH
            or any(ord(char) < 0x20 for char in display_label)
        ):
            raise ValueError("display_label is invalid.")
        if not isinstance(secret_digest, str) or not _DIGEST_PATTERN.fullmatch(secret_digest):
            raise ValueError("secret_digest must be a lowercase SHA-256 hex digest.")
        now = self._clock()
        self._validate_expiry(expires_at, now)
        try:
            with self._transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO clients (client_id, display_label, status, created_at)
                    VALUES (?, ?, 'active', ?)
                    """,
                    (client_id, display_label, now),
                )
                connection.execute(
                    """
                    INSERT INTO client_credentials
                        (credential_id, client_id, secret_digest, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (credential_id, client_id, secret_digest, now, expires_at),
                )
                self._audit(connection, client_id, "client_created", now)
                self._audit(connection, client_id, "credential_created", now)
                client_row = connection.execute(
                    "SELECT * FROM clients WHERE client_id = ?", (client_id,)
                ).fetchone()
                credential_row = connection.execute(
                    "SELECT * FROM client_credentials WHERE credential_id = ?",
                    (credential_id,),
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            raise ClientRegistryConflict(
                "Client or credential conflicts with registry constraints."
            ) from exc
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not provision client.") from exc
        return self._record_client(client_row), self._record_credential(credential_row)

    def create_client(self, client_id: str, display_label: str = "") -> ClientRecord:
        self._require_text(client_id, "client_id")
        if (
            not isinstance(display_label, str)
            or len(display_label) > MAX_LABEL_LENGTH
            or any(ord(char) < 0x20 for char in display_label)
        ):
            raise ValueError("display_label is invalid.")
        now = self._clock()
        try:
            with self._transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO clients (client_id, display_label, status, created_at)
                    VALUES (?, ?, 'active', ?)
                    """,
                    (client_id, display_label, now),
                )
                self._audit(connection, client_id, "client_created", now)
                row = connection.execute(
                    "SELECT * FROM clients WHERE client_id = ?", (client_id,)
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            raise ClientRegistryConflict(
                "Client already exists or violates registry constraints."
            ) from exc
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not create client.") from exc
        return self._record_client(row)

    def get_client(self, client_id: str) -> ClientRecord:
        self._require_text(client_id, "client_id")
        try:
            with closing(self._connect()) as connection:
                row = connection.execute(
                    "SELECT * FROM clients WHERE client_id = ?", (client_id,)
                ).fetchone()
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not read client registry.") from exc
        if row is None:
            raise ClientRegistryConflict("Client does not exist.")
        return self._record_client(row)

    def get_credential(self, credential_id: str) -> ClientCredentialRecord:
        self._require_text(credential_id, "credential_id")
        try:
            with closing(self._connect()) as connection:
                row = connection.execute(
                    "SELECT * FROM client_credentials WHERE credential_id = ?",
                    (credential_id,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not read client credential.") from exc
        if row is None:
            raise ClientRegistryConflict("Credential does not exist.")
        return self._record_credential(row)

    def add_credential(
        self,
        *,
        client_id: str,
        credential_id: str,
        secret_digest: str,
        expires_at: float | None = None,
    ) -> ClientCredentialRecord:
        self._require_text(client_id, "client_id")
        self._require_text(credential_id, "credential_id")
        if not isinstance(secret_digest, str) or not _DIGEST_PATTERN.fullmatch(secret_digest):
            raise ValueError("secret_digest must be a lowercase SHA-256 hex digest.")
        now = self._clock()
        self._validate_expiry(expires_at, now)
        try:
            with self._transaction() as connection:
                client = connection.execute(
                    "SELECT status FROM clients WHERE client_id = ?", (client_id,)
                ).fetchone()
                if client is None or client["status"] != ClientStatus.ACTIVE.value:
                    raise ClientRegistryConflict("Active client does not exist.")
                connection.execute(
                    """
                    UPDATE client_credentials SET revoked_at = ?
                    WHERE client_id = ? AND revoked_at IS NULL
                      AND expires_at IS NOT NULL AND expires_at <= ?
                    """,
                    (now, client_id, now),
                )
                connection.execute(
                    """
                    INSERT INTO client_credentials
                        (credential_id, client_id, secret_digest, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (credential_id, client_id, secret_digest, now, expires_at),
                )
                self._audit(connection, client_id, "credential_created", now)
                row = connection.execute(
                    "SELECT * FROM client_credentials WHERE credential_id = ?",
                    (credential_id,),
                ).fetchone()
        except ClientRegistryConflict:
            raise
        except sqlite3.IntegrityError as exc:
            raise ClientRegistryConflict(
                "Credential conflicts with an existing credential or client."
            ) from exc
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not add client credential.") from exc
        return self._record_credential(row)

    def rotate_credential(
        self,
        *,
        client_id: str,
        credential_id: str,
        secret_digest: str,
        expires_at: float | None = None,
    ) -> ClientCredentialRecord:
        self._require_text(client_id, "client_id")
        self._require_text(credential_id, "credential_id")
        if not isinstance(secret_digest, str) or not _DIGEST_PATTERN.fullmatch(secret_digest):
            raise ValueError("secret_digest must be a lowercase SHA-256 hex digest.")
        now = self._clock()
        self._validate_expiry(expires_at, now)
        try:
            with self._transaction() as connection:
                client = connection.execute(
                    "SELECT status FROM clients WHERE client_id = ?", (client_id,)
                ).fetchone()
                if client is None or client["status"] != ClientStatus.ACTIVE.value:
                    raise ClientRegistryConflict("Active client does not exist.")
                connection.execute(
                    """
                    UPDATE client_credentials SET revoked_at = ?
                    WHERE client_id = ? AND revoked_at IS NULL
                    """,
                    (now, client_id),
                )
                connection.execute(
                    """
                    INSERT INTO client_credentials
                        (credential_id, client_id, secret_digest, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (credential_id, client_id, secret_digest, now, expires_at),
                )
                self._audit(connection, client_id, "credential_rotated", now)
                row = connection.execute(
                    "SELECT * FROM client_credentials WHERE credential_id = ?",
                    (credential_id,),
                ).fetchone()
        except ClientRegistryConflict:
            raise
        except sqlite3.IntegrityError as exc:
            raise ClientRegistryConflict("New credential conflicts with registry state.") from exc
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not rotate client credential.") from exc
        return self._record_credential(row)

    def revoke_credential(self, credential_id: str) -> None:
        self._require_text(credential_id, "credential_id")
        now = self._clock()
        try:
            with self._transaction() as connection:
                row = connection.execute(
                    "SELECT client_id, revoked_at FROM client_credentials WHERE credential_id = ?",
                    (credential_id,),
                ).fetchone()
                if row is None:
                    raise ClientRegistryConflict("Credential does not exist.")
                if row["revoked_at"] is not None:
                    return
                connection.execute(
                    "UPDATE client_credentials SET revoked_at = ? WHERE credential_id = ?",
                    (now, credential_id),
                )
                self._audit(connection, row["client_id"], "credential_revoked", now)
        except ClientRegistryConflict:
            raise
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not revoke client credential.") from exc

    def disable_client(self, client_id: str) -> None:
        self._require_text(client_id, "client_id")
        now = self._clock()
        try:
            with self._transaction() as connection:
                row = connection.execute(
                    "SELECT status FROM clients WHERE client_id = ?", (client_id,)
                ).fetchone()
                if row is None:
                    raise ClientRegistryConflict("Client does not exist.")
                if row["status"] == ClientStatus.DISABLED.value:
                    return
                connection.execute(
                    "UPDATE clients SET status = 'disabled', disabled_at = ? WHERE client_id = ?",
                    (now, client_id),
                )
                connection.execute(
                    """
                    UPDATE client_credentials SET revoked_at = ?
                    WHERE client_id = ? AND revoked_at IS NULL
                    """,
                    (now, client_id),
                )
                self._audit(connection, client_id, "client_disabled", now)
        except ClientRegistryConflict:
            raise
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not disable client.") from exc

    def set_workspace_grants(
        self,
        client_id: str,
        grants: Mapping[str, Iterable[str]],
    ) -> str:
        """Replace all grants atomically and return the resulting deterministic version."""
        self._require_text(client_id, "client_id")
        if not isinstance(grants, Mapping):
            raise TypeError("grants must be a workspace-to-operation mapping.")
        allowed = {operation.value for operation in WorkspaceOperation}
        normalized: dict[str, tuple[str, ...]] = {}
        for workspace, operations in grants.items():
            self._require_text(workspace, "workspace")
            operation_values = tuple(operations)
            if not operation_values or any(
                not isinstance(value, str) or value not in allowed for value in operation_values
            ):
                raise ValueError("Each workspace grant must contain known operations.")
            if len(set(operation_values)) != len(operation_values):
                raise ValueError("Workspace grant operations must be unique.")
            normalized[workspace] = tuple(sorted(operation_values))
        canonical = json.dumps(
            {"client_id": client_id, "grants": normalized},
            sort_keys=True,
            separators=(",", ":"),
        )
        version = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        now = self._clock()
        try:
            with self._transaction() as connection:
                client = connection.execute(
                    "SELECT status FROM clients WHERE client_id = ?", (client_id,)
                ).fetchone()
                if client is None or client["status"] != ClientStatus.ACTIVE.value:
                    raise ClientRegistryConflict("Active client does not exist.")
                connection.execute(
                    "DELETE FROM client_workspace_grants WHERE client_id = ?", (client_id,)
                )
                for workspace, operations in sorted(normalized.items()):
                    connection.execute(
                        """
                        INSERT INTO client_workspace_grants
                            (client_id, workspace, operations_json)
                        VALUES (?, ?, ?)
                        """,
                        (client_id, workspace, json.dumps(operations, separators=(",", ":"))),
                    )
                self._audit(connection, client_id, "workspace_grants_replaced", now)
        except ClientRegistryConflict:
            raise
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not replace client workspace grants.") from exc
        return version

    def get_workspace_grants(self, client_id: str) -> tuple[WorkspaceGrantRecord, ...]:
        self._require_text(client_id, "client_id")
        try:
            with closing(self._connect()) as connection:
                client = connection.execute(
                    "SELECT status FROM clients WHERE client_id = ?", (client_id,)
                ).fetchone()
                if client is None or client["status"] != ClientStatus.ACTIVE.value:
                    raise ClientRegistryConflict("Active client does not exist.")
                rows = connection.execute(
                    """
                    SELECT client_id, workspace, operations_json
                    FROM client_workspace_grants WHERE client_id = ? ORDER BY workspace
                    """,
                    (client_id,),
                ).fetchall()
        except ClientRegistryConflict:
            raise
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not read client workspace grants.") from exc
        result: list[WorkspaceGrantRecord] = []
        for row in rows:
            try:
                operations = json.loads(row["operations_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise ClientRegistryStoreError("Workspace grant is corrupt.") from exc
            if (
                not isinstance(operations, list)
                or not operations
                or any(
                    not isinstance(item, str)
                    or item not in {op.value for op in WorkspaceOperation}
                    for item in operations
                )
                or len(set(operations)) != len(operations)
            ):
                raise ClientRegistryStoreError("Workspace grant contains unsupported operations.")
            result.append(
                WorkspaceGrantRecord(row["client_id"], row["workspace"], tuple(operations))
            )
        return tuple(result)

    def audit_events(self, client_id: str) -> tuple[dict[str, object], ...]:
        self._require_text(client_id, "client_id")
        try:
            with closing(self._connect()) as connection:
                rows = connection.execute(
                    """
                    SELECT actor, target_client_id, event, occurred_at, detail
                    FROM client_registry_audit
                    WHERE target_client_id = ? ORDER BY id
                    """,
                    (client_id,),
                ).fetchall()
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not read client registry audit events.") from exc
        return tuple(dict(row) for row in rows)

    def find_active_client_for_credential(
        self,
        credential_id: str,
        candidate_digest: str,
    ) -> str | None:
        """Return the active client ID only when its credential is currently valid."""
        self._require_text(credential_id, "credential_id")
        now = self._clock()
        try:
            valid_clock = (
                not isinstance(now, bool)
                and isinstance(now, (int, float))
                and math.isfinite(now)
            )
        except OverflowError:
            valid_clock = False
        if not valid_clock:
            raise ClientRegistryStoreError("Client registry clock is invalid.")
        try:
            with closing(self._connect()) as connection:
                row = connection.execute(
                    """
                    SELECT
                        clients.client_id,
                        clients.status,
                        client_credentials.secret_digest,
                        client_credentials.expires_at,
                        client_credentials.revoked_at
                    FROM client_credentials
                    INNER JOIN clients ON clients.client_id = client_credentials.client_id
                    WHERE client_credentials.credential_id = ?
                    """,
                    (credential_id,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not verify client credential.") from exc

        if row is None:
            return None
        try:
            status = ClientStatus(row["status"])
            self._require_text(row["client_id"], "client_id")
        except (ValueError, TypeError) as exc:
            raise ClientRegistryStoreError(
                "Client identity is corrupt; refusing authentication."
            ) from exc
        if status is not ClientStatus.ACTIVE or row["revoked_at"] is not None:
            return None

        expires_at = row["expires_at"]
        if expires_at is not None:
            try:
                valid_expiry = (
                    not isinstance(expires_at, bool)
                    and isinstance(expires_at, (int, float))
                    and math.isfinite(expires_at)
                )
            except OverflowError:
                valid_expiry = False
            if not valid_expiry:
                raise ClientRegistryStoreError(
                    "Credential expiry is corrupt; refusing authentication."
                )
            if expires_at <= now:
                return None

        stored_digest = row["secret_digest"]
        if not isinstance(stored_digest, str) or not _DIGEST_PATTERN.fullmatch(stored_digest):
            raise ClientRegistryStoreError(
                "Credential digest is corrupt; refusing authentication."
            )
        if not self.verify_secret_digest(stored_digest, candidate_digest):
            return None
        return row["client_id"]

    def is_active_credential_for_client(
        self,
        client_id: str,
        credential_id: str,
    ) -> bool:
        """Revalidate a server-owned identity binding after session creation."""
        self._require_text(client_id, "client_id")
        self._require_text(credential_id, "credential_id")
        now = self._clock()
        try:
            valid_clock = (
                not isinstance(now, bool)
                and isinstance(now, (int, float))
                and math.isfinite(now)
            )
        except OverflowError:
            valid_clock = False
        if not valid_clock:
            raise ClientRegistryStoreError("Client registry clock is invalid.")
        try:
            with closing(self._connect()) as connection:
                row = connection.execute(
                    """
                    SELECT
                        clients.client_id,
                        clients.status,
                        client_credentials.credential_id,
                        client_credentials.secret_digest,
                        client_credentials.created_at,
                        client_credentials.expires_at,
                        client_credentials.revoked_at
                    FROM client_credentials
                    INNER JOIN clients ON clients.client_id = client_credentials.client_id
                    WHERE clients.client_id = ? AND client_credentials.credential_id = ?
                    """,
                    (client_id, credential_id),
                ).fetchone()
        except sqlite3.Error as exc:
            raise ClientRegistryStoreError("Could not revalidate client identity.") from exc

        if row is None:
            return False
        try:
            status = ClientStatus(row["status"])
            self._require_text(row["client_id"], "client_id")
            credential = self._record_credential(row)
        except (ValueError, TypeError, ClientRegistryStoreError) as exc:
            raise ClientRegistryStoreError(
                "Client identity is corrupt; refusing session use."
            ) from exc
        if status is not ClientStatus.ACTIVE or credential.revoked_at is not None:
            return False
        expires_at = credential.expires_at
        if expires_at is None:
            return True
        try:
            valid_expiry = (
                not isinstance(expires_at, bool)
                and isinstance(expires_at, (int, float))
                and math.isfinite(expires_at)
            )
        except OverflowError:
            valid_expiry = False
        if not valid_expiry:
            raise ClientRegistryStoreError(
                "Credential expiry is corrupt; refusing session use."
            )
        return expires_at > now

    def run_if_identity_active(
        self,
        client_id: str,
        credential_id: str,
        action: Callable[[], object],
        *,
        workspace: str | None = None,
        operation: str | None = None,
    ) -> tuple[bool, object | None]:
        """Run a bounded commit action while identity and optional grant changes are serialized.

        BEGIN IMMEDIATE establishes a cross-process ordering point shared with every
        registry mutation (revoke, rotate, and disable). If this lease starts first,
        the action completes before that mutation can commit. If the mutation starts
        first, the identity check observes its result and the action is not invoked.
        The callback must not write to this registry and should be kept as short as
        the protected side effect permits. When workspace and operation are both
        supplied, the exact current per-client grant is checked in this transaction.
        Missing grants return (False, None). Storage errors fail closed.
        """
        self._require_text(client_id, "client_id")
        self._require_text(credential_id, "credential_id")
        if not callable(action):
            raise TypeError("action must be callable.")
        if (workspace is None) != (operation is None):
            raise ValueError("workspace and operation must be supplied together.")
        if workspace is not None:
            self._require_text(workspace, "workspace")
            if not isinstance(operation, str) or operation not in {
                item.value for item in WorkspaceOperation
            }:
                raise ValueError("operation must be a known workspace operation.")
        now = self._clock()
        try:
            valid_clock = (
                not isinstance(now, bool)
                and isinstance(now, (int, float))
                and math.isfinite(now)
            )
        except OverflowError:
            valid_clock = False
        if not valid_clock:
            raise ClientRegistryStoreError("Client registry clock is invalid.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT
                    clients.status AS client_status,
                    client_credentials.credential_id,
                    client_credentials.client_id,
                    client_credentials.secret_digest,
                    client_credentials.created_at,
                    client_credentials.expires_at,
                    client_credentials.revoked_at
                FROM client_credentials
                INNER JOIN clients ON clients.client_id = client_credentials.client_id
                WHERE clients.client_id = ? AND client_credentials.credential_id = ?
                """,
                (client_id, credential_id),
            ).fetchone()
            if row is None:
                connection.commit()
                return False, None
            try:
                status = ClientStatus(row["client_status"])
                self._require_text(row["client_id"], "client_id")
                credential = self._record_credential(row)
            except (ValueError, TypeError, ClientRegistryStoreError) as exc:
                raise ClientRegistryStoreError(
                    "Client identity is corrupt; refusing commit authorization."
                ) from exc
            expires_at = credential.expires_at
            if expires_at is not None:
                try:
                    valid_expiry = (
                        not isinstance(expires_at, bool)
                        and isinstance(expires_at, (int, float))
                        and math.isfinite(expires_at)
                    )
                except OverflowError:
                    valid_expiry = False
                if not valid_expiry:
                    raise ClientRegistryStoreError(
                        "Credential expiry is corrupt; refusing commit authorization."
                    )
            active = (
                status is ClientStatus.ACTIVE
                and credential.revoked_at is None
                and (expires_at is None or expires_at > now)
            )
            if not active:
                connection.commit()
                return False, None
            if workspace is not None and operation is not None:
                grant_row = connection.execute(
                    """
                    SELECT operations_json
                    FROM client_workspace_grants
                    WHERE client_id = ? AND workspace = ?
                    """,
                    (client_id, workspace),
                ).fetchone()
                if grant_row is None:
                    connection.commit()
                    return False, None
                try:
                    granted_operations = json.loads(grant_row["operations_json"])
                except (TypeError, json.JSONDecodeError) as exc:
                    raise ClientRegistryStoreError(
                        "Workspace grant is corrupt; refusing commit authorization."
                    ) from exc
                known_operations = {item.value for item in WorkspaceOperation}
                if (
                    not isinstance(granted_operations, list)
                    or not granted_operations
                    or any(
                        not isinstance(item, str) or item not in known_operations
                        for item in granted_operations
                    )
                    or len(set(granted_operations)) != len(granted_operations)
                ):
                    raise ClientRegistryStoreError(
                        "Workspace grant is corrupt; refusing commit authorization."
                    )
                if operation not in granted_operations:
                    connection.commit()
                    return False, None
            result = action()
            connection.commit()
            return True, result
        except ClientRegistryStoreError:
            connection.rollback()
            raise
        except sqlite3.Error as exc:
            connection.rollback()
            raise ClientRegistryStoreError(
                "Could not establish the client commit authorization lease."
            ) from exc
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def verify_secret_digest(expected_digest: str, candidate_digest: str) -> bool:
        """Constant-time comparison helper for future transport authentication."""
        if (
            not isinstance(expected_digest, str)
            or not _DIGEST_PATTERN.fullmatch(expected_digest)
            or not isinstance(candidate_digest, str)
            or not _DIGEST_PATTERN.fullmatch(candidate_digest)
        ):
            return False
        return hmac.compare_digest(expected_digest, candidate_digest)
