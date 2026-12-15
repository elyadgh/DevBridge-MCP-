"""Platform-independent, authenticated approval decision protocol.

This module validates only a decision for an already-created approval request.
It does not authenticate a Windows process or decide whether a mutation is safe;
those responsibilities belong to the trusted IPC adapter and application service.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import time
from typing import Final

PROTOCOL_VERSION: Final[int] = 1
MAX_FRAME_BYTES: Final[int] = 32 * 1024
MIN_SECRET_BYTES: Final[int] = 32
_MAX_FIELD_CHARS: Final[int] = 256
_MAC_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_DECISIONS: Final[frozenset[str]] = frozenset({"approve", "reject"})


class DecisionProtocolError(ValueError):
    """A decision frame is malformed, unauthenticated, stale, or out of scope."""


def generate_nonce() -> str:
    """Create a fresh, unpredictable nonce for one approval interaction."""
    return secrets.token_urlsafe(32)


def _require_secret(secret: bytes) -> None:
    if not isinstance(secret, bytes) or len(secret) < MIN_SECRET_BYTES:
        raise DecisionProtocolError("The IPC capability secret is invalid.")


def _require_field(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > _MAX_FIELD_CHARS
        or "\x00" in value
        or any(ord(char) < 0x20 for char in value)
    ):
        raise DecisionProtocolError(f"The {field} field is invalid.")
    return value


def _canonical_payload(*, request_id: str, nonce: str, decision: str) -> bytes:
    payload = {
        "decision": decision,
        "nonce": nonce,
        "request_id": request_id,
        "version": PROTOCOL_VERSION,
    }
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sign_decision(
    secret: bytes,
    *,
    request_id: str,
    nonce: str,
    decision: str,
) -> bytes:
    """Build a bounded response frame for the trusted UI child process."""
    _require_secret(secret)
    request_id = _require_field(request_id, "request_id")
    nonce = _require_field(nonce, "nonce")
    if not isinstance(decision, str) or decision not in _DECISIONS:
        raise DecisionProtocolError("The decision must be approve or reject.")

    payload = _canonical_payload(
        request_id=request_id,
        nonce=nonce,
        decision=decision,
    )
    mac = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    frame = json.dumps(
        {
            "decision": decision,
            "mac": mac,
            "nonce": nonce,
            "request_id": request_id,
            "version": PROTOCOL_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    if len(frame) > MAX_FRAME_BYTES:
        raise DecisionProtocolError("The decision frame exceeds the size limit.")
    return frame


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DecisionProtocolError("Duplicate JSON object keys are not allowed.")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise DecisionProtocolError(f"Non-finite JSON value {value} is not allowed.")


def verify_decision_frame(
    frame: bytes,
    *,
    secret: bytes,
    expected_request_id: str,
    expected_nonce: str,
    expires_at: float,
    now: float | None = None,
) -> str:
    """Verify one response and return its decision.

    The caller must additionally enforce one-response semantics, verify the named-pipe
    client PID and SID, and ensure the nonce is consumed exactly once.
    """
    _require_secret(secret)
    expected_request_id = _require_field(expected_request_id, "expected_request_id")
    expected_nonce = _require_field(expected_nonce, "expected_nonce")

    if not isinstance(frame, bytes) or not frame or len(frame) > MAX_FRAME_BYTES:
        raise DecisionProtocolError("The decision frame is empty or exceeds the size limit.")

    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        raise DecisionProtocolError("The approval expiry is invalid.")
    if not math.isfinite(float(expires_at)):
        raise DecisionProtocolError("The approval expiry is invalid.")
    checked_now = time.time() if now is None else now
    if isinstance(checked_now, bool) or not isinstance(checked_now, (int, float)):
        raise DecisionProtocolError("The verification time is invalid.")
    if not math.isfinite(float(checked_now)) or checked_now >= float(expires_at):
        raise DecisionProtocolError("The approval interaction has expired.")

    try:
        decoded = frame.decode("utf-8", errors="strict")
        message = json.loads(
            decoded,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except DecisionProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise DecisionProtocolError("The decision frame is not valid UTF-8 JSON.") from exc

    if not isinstance(message, dict):
        raise DecisionProtocolError("The decision frame must be a JSON object.")
    required = {"version", "request_id", "nonce", "decision", "mac"}
    if set(message) != required:
        raise DecisionProtocolError("The decision frame has missing or unknown fields.")

    version = message["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != PROTOCOL_VERSION:
        raise DecisionProtocolError("The decision protocol version is unsupported.")

    request_id = _require_field(message["request_id"], "request_id")
    nonce = _require_field(message["nonce"], "nonce")
    decision = message["decision"]
    mac = message["mac"]
    if not isinstance(decision, str) or decision not in _DECISIONS:
        raise DecisionProtocolError("The decision must be approve or reject.")
    if not isinstance(mac, str) or not _MAC_RE.fullmatch(mac):
        raise DecisionProtocolError("The decision authentication code is malformed.")
    if request_id != expected_request_id or nonce != expected_nonce:
        raise DecisionProtocolError("The decision is bound to a different or stale request.")

    payload = _canonical_payload(
        request_id=request_id,
        nonce=nonce,
        decision=decision,
    )
    expected_mac = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, expected_mac):
        raise DecisionProtocolError("The decision authentication code is invalid.")
    return decision
