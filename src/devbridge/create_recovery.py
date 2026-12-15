"""Pure recovery planner for journalled create-only transactions.

The planner never touches files, consumes approvals, retries writes, or deletes by path.
A caller must obtain observations from held directory/file HANDLEs and perform a
separately authorized action only when the returned decision permits exact-handle cleanup.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from enum import StrEnum

from devbridge.create_journal import (
    MAX_CREATE_BYTES,
    CreateFileIdentity,
    CreateTransaction,
    CreateTransactionState,
)


class ObservationCompleteness(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class RecoveryAction(StrEnum):
    NO_ACTION = "no_action"
    ABORT_NO_STAGE = "abort_no_stage"
    REMOVE_EXACT_STAGE = "remove_exact_stage"
    MARK_PUBLISHED = "mark_published"
    KEEP_PUBLISHED = "keep_published"
    MANUAL_REVIEW = "manual_review"


@dataclass(frozen=True, slots=True)
class FileObservation:
    """Metadata acquired from a no-follow HANDLE opened relative to the held parent."""

    identity: CreateFileIdentity
    link_count: int
    is_reparse_point: bool = False
    is_directory: bool = False
    content_sha256: str | None = None
    content_size_bytes: int | None = None
    delete_pending: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.identity, CreateFileIdentity):
            raise TypeError("identity must be a handle-derived CreateFileIdentity.")
        if (
            not isinstance(self.link_count, int)
            or isinstance(self.link_count, bool)
            or self.link_count < 1
        ):
            raise ValueError("link_count must be a positive integer.")
        if (
            not isinstance(self.is_reparse_point, bool)
            or not isinstance(self.is_directory, bool)
            or not isinstance(self.delete_pending, bool)
        ):
            raise TypeError("File type flags must be boolean.")
        if (self.content_sha256 is None) != (self.content_size_bytes is None):
            raise ValueError("Content digest and size must be supplied together.")
        if self.content_sha256 is not None and (
            not isinstance(self.content_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", self.content_sha256)
        ):
            raise ValueError("content_sha256 must be a lowercase SHA-256 hex digest.")
        if self.content_size_bytes is not None and (
            not isinstance(self.content_size_bytes, int)
            or isinstance(self.content_size_bytes, bool)
            or not 0 <= self.content_size_bytes <= MAX_CREATE_BYTES
        ):
            raise ValueError("content_size_bytes is outside the supported range.")


@dataclass(frozen=True, slots=True)
class RecoveryDecision:
    action: RecoveryAction
    reason: str
    expected_stage_identity: CreateFileIdentity | None


def _safe_observation(observation: FileObservation | None) -> bool:
    return observation is None or (
        isinstance(observation, FileObservation)
        and not observation.is_reparse_point
        and not observation.is_directory
        and not observation.delete_pending
        and observation.link_count == 1
    )


def _matches_approved_content(
    transaction: CreateTransaction,
    observation: FileObservation | None,
) -> bool:
    return observation is not None and (
        observation.content_sha256 == transaction.expected_sha256
        and observation.content_size_bytes == transaction.expected_size_bytes
    )


def classify_create_recovery(
    transaction: CreateTransaction,
    *,
    observed_parent_identity_chain: tuple[str, ...],
    stage: FileObservation | None,
    target: FileObservation | None,
    observation_completeness: ObservationCompleteness,
) -> RecoveryDecision:
    """Classify only after authoritative handle-relative observations; lookup errors fail closed."""
    expected = transaction.stage_identity

    if observation_completeness is not ObservationCompleteness.COMPLETE:
        return RecoveryDecision(
            RecoveryAction.MANUAL_REVIEW,
            "One or more stage/target lookups were incomplete or failed; absence is not established.",
            expected,
        )
    if observed_parent_identity_chain != transaction.parent_identity_chain:
        return RecoveryDecision(
            RecoveryAction.MANUAL_REVIEW,
            "The held parent-directory identity chain differs from the journal.",
            expected,
        )
    if not _safe_observation(stage) or not _safe_observation(target):
        return RecoveryDecision(
            RecoveryAction.MANUAL_REVIEW,
            "A stage or target is a reparse point, directory, hard-linked file, or invalid observation.",
            expected,
        )

    stage_identity = stage.identity if stage is not None else None
    target_identity = target.identity if target is not None else None

    if transaction.state is CreateTransactionState.ABORTED:
        return RecoveryDecision(RecoveryAction.NO_ACTION, "The transaction is already aborted.", expected)

    if transaction.state is CreateTransactionState.PREPARING:
        if stage is None:
            # Without a recorded file ID, absence at this name cannot rule out an externally
            # moved orphan. The planner must not silently resolve this uncertainty.
            return RecoveryDecision(
                RecoveryAction.MANUAL_REVIEW,
                "No stage exists at the journalled name, but no file identity was recorded to rule out a moved orphan.",
                None,
            )
        return RecoveryDecision(
            RecoveryAction.MANUAL_REVIEW,
            "A stage exists but its file identity was not durably bound before interruption.",
            None,
        )

    if transaction.state is CreateTransactionState.STAGED:
        if expected is None:
            return RecoveryDecision(
                RecoveryAction.MANUAL_REVIEW,
                "STAGED journal record is missing its file identity.",
                None,
            )
        if target_identity == expected:
            return RecoveryDecision(
                RecoveryAction.MANUAL_REVIEW,
                "The target unexpectedly identifies a STAGED object before the READY milestone.",
                expected,
            )
        if stage is None:
            return RecoveryDecision(
                RecoveryAction.MANUAL_REVIEW,
                "The bound staging object is missing; it may have been moved outside the journalled name.",
                expected,
            )
        if stage_identity == expected:
            return RecoveryDecision(
                RecoveryAction.REMOVE_EXACT_STAGE,
                "The stage still identifies the exact bound file object; cleanup may use this HANDLE only.",
                expected,
            )
        return RecoveryDecision(
            RecoveryAction.MANUAL_REVIEW,
            "The staging name now identifies a different file object.",
            expected,
        )

    if transaction.state is CreateTransactionState.READY:
        if expected is None:
            return RecoveryDecision(
                RecoveryAction.MANUAL_REVIEW,
                "READY journal record is missing its file identity.",
                None,
            )
        if target_identity == expected:
            if stage is not None:
                return RecoveryDecision(
                    RecoveryAction.MANUAL_REVIEW,
                    "The target matches the READY file but the staging name is unexpectedly occupied.",
                    expected,
                )
            if not _matches_approved_content(transaction, target):
                return RecoveryDecision(
                    RecoveryAction.MANUAL_REVIEW,
                    "The target identity matches, but its same-HANDLE content digest or size differs from the approved bytes.",
                    expected,
                )
            if target is not None and target.link_count == 1:
                return RecoveryDecision(
                    RecoveryAction.MARK_PUBLISHED,
                    "The target HANDLE identifies the exact READY file and its content matches the approved digest and size; record publication without replay.",
                    expected,
                )
        if stage is not None and stage_identity == expected:
            if not _matches_approved_content(transaction, stage):
                return RecoveryDecision(
                    RecoveryAction.MANUAL_REVIEW,
                    "The stage identity matches, but its same-HANDLE content digest or size differs from the approved bytes.",
                    expected,
                )
            return RecoveryDecision(
                RecoveryAction.REMOVE_EXACT_STAGE,
                "The target does not identify the staged object; remove only the exact stage HANDLE.",
                expected,
            )
        return RecoveryDecision(
            RecoveryAction.MANUAL_REVIEW,
            "Neither the target nor stage can be safely reconciled with the READY file identity.",
            expected,
        )

    if transaction.state is CreateTransactionState.PUBLISHED:
        if target_identity == expected and stage is None:
            return RecoveryDecision(
                RecoveryAction.KEEP_PUBLISHED,
                "The target still identifies the published file; do not repeat or modify the operation.",
                expected,
            )
        return RecoveryDecision(
            RecoveryAction.MANUAL_REVIEW,
            "The published target is missing, changed, or accompanied by an unexpected stage entry.",
            expected,
        )

    return RecoveryDecision(
        RecoveryAction.MANUAL_REVIEW,
        "The transaction is already marked for recovery review and requires an operator decision.",
        expected,
    )
