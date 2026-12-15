"""Pure, fail-closed recovery classifier for replacement transactions.

The classifier consumes observations that must be obtained through held, verified
Windows HANDLEs. It never opens paths, mutates files, consumes approvals, or replays
a rename. Every returned action is a recommendation for a separately reviewed,
explicit recovery executor.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import (
    MAX_REPLACE_BYTES,
    ReplaceState,
    ReplaceTransaction,
)

import re

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ObservationCompleteness(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class RecoveryAction(StrEnum):
    NO_ACTION = "no_action"
    ABORT_NO_STAGE = "abort_no_stage"
    REMOVE_EXACT_STAGE = "remove_exact_stage"
    MARK_BACKUP_PRESERVED = "mark_backup_preserved"
    MARK_PUBLISHED = "mark_published"
    MARK_RESTORED = "mark_restored"
    RESTORE_ORIGINAL_BACKUP = "restore_original_backup"
    KEEP_PUBLISHED = "keep_published"
    MANUAL_REVIEW = "manual_review"


@dataclass(frozen=True, slots=True)
class ReplaceFileObservation:
    """Metadata and optional content hash acquired from one held file HANDLE."""

    identity: CreateFileIdentity
    link_count: int
    reparse_point: bool = False
    directory: bool = False
    delete_pending: bool = False
    content_sha256: str | None = None
    content_size_bytes: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.identity, CreateFileIdentity):
            raise TypeError("identity must come from a verified file HANDLE.")
        if (
            not isinstance(self.link_count, int)
            or isinstance(self.link_count, bool)
            or self.link_count < 1
        ):
            raise ValueError("link_count must be a positive integer.")
        for field_name in ("reparse_point", "directory", "delete_pending"):
            if type(getattr(self, field_name)) is not bool:
                raise TypeError(f"{field_name} must be boolean.")
        if (self.content_sha256 is None) != (self.content_size_bytes is None):
            raise ValueError("content digest and size must be supplied together.")
        if self.content_sha256 is not None:
            if not isinstance(self.content_sha256, str) or not _SHA256.fullmatch(self.content_sha256):
                raise ValueError("content_sha256 must be a lowercase SHA-256 digest.")
            if (
                not isinstance(self.content_size_bytes, int)
                or isinstance(self.content_size_bytes, bool)
                or not 0 <= self.content_size_bytes <= MAX_REPLACE_BYTES
            ):
                raise ValueError("content_size_bytes is outside the supported bound.")


@dataclass(frozen=True, slots=True)
class RecoveryDecision:
    action: RecoveryAction
    reason: str
    expected_original_identity: CreateFileIdentity
    expected_stage_identity: CreateFileIdentity | None
    expected_backup_identity: CreateFileIdentity | None


def _manual(record: ReplaceTransaction, reason: str) -> RecoveryDecision:
    return RecoveryDecision(
        RecoveryAction.MANUAL_REVIEW,
        reason,
        record.original_identity,
        record.stage_identity,
        record.backup_identity,
    )


def _safe_observation(value: ReplaceFileObservation | None, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, ReplaceFileObservation):
        return f"{label} observation has an unsupported type."
    if value.reparse_point or value.directory or value.delete_pending or value.link_count != 1:
        return f"{label} has unsafe metadata or is hard-linked."
    return None


def _matches_content(
    observation: ReplaceFileObservation | None,
    digest: str,
    size: int,
) -> bool:
    return (
        observation is not None
        and observation.content_sha256 == digest
        and observation.content_size_bytes == size
    )


def _matches_identity(
    observation: ReplaceFileObservation | None,
    identity: CreateFileIdentity | None,
) -> bool:
    return observation is not None and identity is not None and observation.identity == identity


def classify_replace_recovery(
    record: ReplaceTransaction,
    *,
    observed_parent_identity_chain: tuple[str, ...],
    target: ReplaceFileObservation | None,
    stage: ReplaceFileObservation | None,
    backup: ReplaceFileObservation | None,
    observation_completeness: ObservationCompleteness,
) -> RecoveryDecision:
    """Classify one complete handle-relative namespace snapshot without mutating it.

    None means confirmed absence only when observation_completeness is COMPLETE.
    The caller must keep the parent HANDLE chain alive while obtaining every
    observation; path-based stat/list results are not acceptable inputs.
    """
    if not isinstance(record, ReplaceTransaction):
        raise TypeError("record must be a validated ReplaceTransaction.")
    if not isinstance(observation_completeness, ObservationCompleteness):
        raise TypeError("observation_completeness must be a known enum value.")

    if observation_completeness is ObservationCompleteness.INCOMPLETE:
        return _manual(record, "Observation is incomplete; absence is not established.")
    if observed_parent_identity_chain != record.parent_identity_chain:
        return _manual(record, "Parent HANDLE identity chain changed.")

    for value, label in ((target, "Target"), (stage, "Stage"), (backup, "Backup")):
        issue = _safe_observation(value, label)
        if issue:
            return _manual(record, issue)

    if stage is not None:
        if record.stage_identity is None:
            return _manual(record, "A stage object exists but the journal never recorded its identity.")
        if stage.identity != record.stage_identity:
            return _manual(record, "Stage name resolves to an unrelated file identity.")
    if backup is not None:
        if state_is_backup_pending := (record.state is ReplaceState.BACKUP_PRESERVE_PENDING):
            if backup.identity != record.original_identity:
                return _manual(record, "Backup name is occupied by an unrelated object before preservation is journalled.")
        else:
            if record.backup_identity is None:
                return _manual(record, "A backup object exists but the journal never recorded its identity.")
            if backup.identity != record.original_identity or backup.identity != record.backup_identity:
                return _manual(record, "Backup name does not resolve to the exact original file identity.")

    state = record.state
    target_is_original = _matches_identity(target, record.original_identity)
    target_is_stage = _matches_identity(target, record.stage_identity)
    backup_is_original = (
        _matches_identity(backup, record.original_identity)
        and (
            record.backup_identity == record.original_identity
            or record.state is ReplaceState.BACKUP_PRESERVE_PENDING
        )
    )
    stage_is_exact = _matches_identity(stage, record.stage_identity)

    if state in (ReplaceState.PREPARING, ReplaceState.STAGED, ReplaceState.READY, ReplaceState.ABORTED):
        if backup is not None:
            return _manual(record, "Backup exists before the journal recorded backup preservation.")
        if not target_is_original:
            return _manual(record, "Original target is absent or its identity changed before backup preservation.")
        if not _matches_content(target, record.expected_old_sha256, record.expected_old_size_bytes):
            return _manual(record, "Original target content no longer matches the journal.")
        if state is ReplaceState.PREPARING:
            if stage is not None:
                return _manual(record, "PREPARING contains an unbound stage object.")
            return RecoveryDecision(
                RecoveryAction.ABORT_NO_STAGE,
                "Original target is unchanged and the stage name is confirmed absent.",
                record.original_identity, None, None,
            )
        if state is ReplaceState.ABORTED:
            if stage is not None:
                return _manual(record, "ABORTED transaction still has a stage object.")
            return RecoveryDecision(
                RecoveryAction.NO_ACTION,
                "Aborted transaction has the original target and no stage or backup.",
                record.original_identity, record.stage_identity, None,
            )
        if not stage_is_exact:
            return _manual(record, "Journalled stage identity is absent; its location cannot be safely inferred.")
        if state is ReplaceState.READY and not _matches_content(
            stage, record.expected_new_sha256, record.expected_new_size_bytes
        ):
            return _manual(record, "READY stage content differs from the approved replacement.")
        return RecoveryDecision(
            RecoveryAction.REMOVE_EXACT_STAGE,
            "Original target is unchanged; only the exact journalled stage may be removed by HANDLE.",
            record.original_identity, record.stage_identity, None,
        )

    if state is ReplaceState.BACKUP_PRESERVE_PENDING:
        if target_is_original and backup is None:
            if not _matches_content(target, record.expected_old_sha256, record.expected_old_size_bytes):
                return _manual(record, "Original target content changed before backup preservation.")
            if stage is None:
                return _manual(record, "Backup preservation is pending but the exact stage is absent.")
            if not _matches_content(stage, record.expected_new_sha256, record.expected_new_size_bytes):
                return _manual(record, "Ready stage content differs before backup preservation.")
            return RecoveryDecision(
                RecoveryAction.REMOVE_EXACT_STAGE,
                "Original target was not moved; remove only the exact staged replacement and abort.",
                record.original_identity, record.stage_identity, None,
            )
        if target is None and backup_is_original:
            if not _matches_content(backup, record.expected_old_sha256, record.expected_old_size_bytes):
                return _manual(record, "Moved original backup content differs before journal reconciliation.")
            if stage is None or not _matches_content(
                stage, record.expected_new_sha256, record.expected_new_size_bytes
            ):
                return _manual(record, "Backup moved but the exact ready stage cannot be verified.")
            return RecoveryDecision(
                RecoveryAction.MARK_BACKUP_PRESERVED,
                "The original is already at the exact backup name; reconcile the journal before further recovery.",
                record.original_identity, record.stage_identity, record.original_identity,
            )
        return _manual(record, "Backup-preserve-pending namespace does not match a safe pre- or post-rename state.")

    if state is ReplaceState.STAGE_CLEANUP_PENDING:
        # Cleanup intent may have been recorded while the stage was only partially
        # written. Its exact HANDLE identity and safe metadata, not its bytes, bind deletion.
        if target_is_original and backup is None:
            if not _matches_content(target, record.expected_old_sha256, record.expected_old_size_bytes):
                return _manual(record, "Original target content differs during stage cleanup recovery.")
            if stage is not None:
                return RecoveryDecision(
                    RecoveryAction.REMOVE_EXACT_STAGE,
                    "The original target is intact; remove only the exact cleanup-pending stage.",
                    record.original_identity, record.stage_identity, None,
                )
            if record.backup_identity is not None:
                return RecoveryDecision(
                    RecoveryAction.MARK_RESTORED,
                    "The original file is back at its target name and stage/backup names are absent; reconcile the journal only.",
                    record.original_identity, record.stage_identity, record.backup_identity,
                )
            return RecoveryDecision(
                RecoveryAction.ABORT_NO_STAGE,
                "The original target is intact and the cleanup-pending stage is already absent.",
                record.original_identity, record.stage_identity, None,
            )
        if target is None and backup_is_original:
            if not _matches_content(backup, record.expected_old_sha256, record.expected_old_size_bytes):
                return _manual(record, "Original backup content differs during stage cleanup recovery.")
            if stage is not None:
                return RecoveryDecision(
                    RecoveryAction.REMOVE_EXACT_STAGE,
                    "The original backup is intact; remove only the exact cleanup-pending stage before restoring.",
                    record.original_identity, record.stage_identity, record.backup_identity,
                )
            return RecoveryDecision(
                RecoveryAction.RESTORE_ORIGINAL_BACKUP,
                "The stage is absent and the exact original backup is intact; restore with explicit approval.",
                record.original_identity, None, record.backup_identity,
            )
        return _manual(record, "Cleanup-pending namespace does not match either safe pre-backup or backup-preserved state.")

    if state is ReplaceState.BACKUP_PRESERVED:
        if backup is None:
            if (
                target_is_original
                and _matches_content(target, record.expected_old_sha256, record.expected_old_size_bytes)
            ):
                if stage is not None:
                    return RecoveryDecision(
                        RecoveryAction.REMOVE_EXACT_STAGE,
                        "The original is restored; remove only the exact remaining stage before journal reconciliation.",
                        record.original_identity, record.stage_identity, record.backup_identity,
                    )
                return RecoveryDecision(
                    RecoveryAction.MARK_RESTORED,
                    "The exact original is back at the target name and the backup/stage names are absent; reconcile the journal only.",
                    record.original_identity, record.stage_identity, record.backup_identity,
                )
            return _manual(record, "BACKUP_PRESERVED is missing its backup without a verified restored original.")
        if not backup_is_original:
            return _manual(record, "BACKUP_PRESERVED requires the exact original backup.")
        if not _matches_content(backup, record.expected_old_sha256, record.expected_old_size_bytes):
            return _manual(record, "Preserved backup content differs from the original.")
        if target is None:
            if stage is not None:
                if not _matches_content(stage, record.expected_new_sha256, record.expected_new_size_bytes):
                    return _manual(record, "Stage content differs from the approved replacement.")
                return RecoveryDecision(
                    RecoveryAction.REMOVE_EXACT_STAGE,
                    "The original backup is intact; remove only the exact staged replacement before restoring the original.",
                    record.original_identity, record.stage_identity, record.backup_identity,
                )
            return RecoveryDecision(
                RecoveryAction.RESTORE_ORIGINAL_BACKUP,
                "Target and stage names are absent and the exact original backup is intact; restore only with explicit recovery approval.",
                record.original_identity, record.stage_identity, record.backup_identity,
            )
        if not target_is_stage:
            return _manual(record, "Target name resolves to an unrelated object during the backup/publish gap.")
        if stage is not None:
            return _manual(record, "Both stage and target names resolve to the staged identity.")
        if not _matches_content(target, record.expected_new_sha256, record.expected_new_size_bytes):
            return _manual(record, "Published target content differs from the approved replacement.")
        return RecoveryDecision(
            RecoveryAction.MARK_PUBLISHED,
            "Target and backup identities/content match the completed publish; reconcile journal only.",
            record.original_identity, record.stage_identity, record.backup_identity,
        )

    if state is ReplaceState.PUBLISHED:
        if not target_is_stage or stage is not None or not backup_is_original:
            return _manual(record, "PUBLISHED target/stage/backup namespace does not match journal identities.")
        if not _matches_content(target, record.expected_new_sha256, record.expected_new_size_bytes):
            return _manual(record, "Published target content differs from the approved replacement.")
        if not _matches_content(backup, record.expected_old_sha256, record.expected_old_size_bytes):
            return _manual(record, "Original backup content differs from the recorded original.")
        return RecoveryDecision(
            RecoveryAction.KEEP_PUBLISHED,
            "Published target and preserved original backup both match; no filesystem action is required.",
            record.original_identity, record.stage_identity, record.backup_identity,
        )

    if state is ReplaceState.RESTORED:
        if (
            target_is_original
            and stage is None
            and backup is None
            and _matches_content(target, record.expected_old_sha256, record.expected_old_size_bytes)
        ):
            return RecoveryDecision(
                RecoveryAction.NO_ACTION,
                "Original file is restored and all transaction names are absent.",
                record.original_identity, None, None,
            )
        return _manual(record, "RESTORED namespace does not match the verified original-only state.")

    if state is ReplaceState.CLEANUP_PENDING:
        return _manual(record, "Backup cleanup is not implemented; preserve all objects for operator review.")

    return _manual(record, "Transaction is marked RECOVERY_REQUIRED and needs operator review.")
