from __future__ import annotations

import json

import pytest

from devbridge.approval_protocol import (
    MAX_FRAME_BYTES,
    DecisionProtocolError,
    generate_nonce,
    sign_decision,
    verify_decision_frame,
)


SECRET = b"s" * 32
REQUEST_ID = "request-123"
NONCE = "nonce-456"


def verify(frame: bytes, **overrides: object) -> str:
    values: dict[str, object] = {
        "secret": SECRET,
        "expected_request_id": REQUEST_ID,
        "expected_nonce": NONCE,
        "expires_at": 200.0,
        "now": 100.0,
    }
    values.update(overrides)
    return verify_decision_frame(frame, **values)  # type: ignore[arg-type]


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_round_trip_valid_decision(decision: str) -> None:
    frame = sign_decision(
        SECRET,
        request_id=REQUEST_ID,
        nonce=NONCE,
        decision=decision,
    )
    assert verify(frame) == decision


def test_nonce_is_unpredictable_and_unique() -> None:
    first = generate_nonce()
    second = generate_nonce()
    assert len(first) >= 40
    assert first != second


def test_rejects_wrong_request_or_stale_nonce() -> None:
    frame = sign_decision(SECRET, request_id=REQUEST_ID, nonce=NONCE, decision="approve")
    with pytest.raises(DecisionProtocolError, match="different or stale"):
        verify(frame, expected_request_id="other-request")
    with pytest.raises(DecisionProtocolError, match="different or stale"):
        verify(frame, expected_nonce="old-nonce")


def test_rejects_wrong_secret_and_tampered_decision() -> None:
    frame = sign_decision(SECRET, request_id=REQUEST_ID, nonce=NONCE, decision="approve")
    with pytest.raises(DecisionProtocolError, match="authentication code is invalid"):
        verify(frame, secret=b"x" * 32)

    message = json.loads(frame)
    message["decision"] = "reject"
    with pytest.raises(DecisionProtocolError, match="authentication code is invalid"):
        verify(json.dumps(message).encode())


def test_rejects_expired_interaction() -> None:
    frame = sign_decision(SECRET, request_id=REQUEST_ID, nonce=NONCE, decision="approve")
    with pytest.raises(DecisionProtocolError, match="expired"):
        verify(frame, now=200.0)


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"not-json",
        b"\xff",
        b'{"version":NaN}',
        b'{"version":1,"version":1}',
        b'{"version":1,"request_id":"request-123","nonce":"nonce-456",'
        b'"decision":"approve","mac":"' + b"0" * 64 + b'","extra":true}',
        b'{"version":true,"request_id":"request-123","nonce":"nonce-456",'
        b'"decision":"approve","mac":"' + b"0" * 64 + b'"}',
    ],
)
def test_rejects_malformed_duplicate_unknown_and_nonfinite_frames(frame: bytes) -> None:
    with pytest.raises(DecisionProtocolError):
        verify(frame)


def test_rejects_oversized_frame() -> None:
    with pytest.raises(DecisionProtocolError, match="size limit"):
        verify(b" " * (MAX_FRAME_BYTES + 1))


@pytest.mark.parametrize("decision", ["yes", "APPROVE", "", None])
def test_signer_rejects_unsupported_decision(decision: object) -> None:
    with pytest.raises(DecisionProtocolError):
        sign_decision(SECRET, request_id=REQUEST_ID, nonce=NONCE, decision=decision)  # type: ignore[arg-type]


def test_signer_rejects_short_secret() -> None:
    with pytest.raises(DecisionProtocolError, match="secret"):
        sign_decision(b"short", request_id=REQUEST_ID, nonce=NONCE, decision="approve")
