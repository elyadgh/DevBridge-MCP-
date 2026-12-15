from __future__ import annotations

import base64
import io
import json
from types import SimpleNamespace

import pytest

from devbridge import approval_ui


def make_payload() -> dict[str, object]:
    return {
        "version": 1,
        "request_id": "request-1",
        "nonce": "nonce-1",
        "expires_at": 2_000_000_000.0,
        "secret": base64.b64encode(b"x" * 32).decode("ascii"),
        "display": {
            "operation": "write_text_file",
            "target": "src/example.py",
            "effect": "Creates one new text file.",
            "resource_fingerprint": "f" * 64,
            "workspace": "repo",
            "client_id": "client-1",
            "session_id": "session-1",
            "arguments": '{"path":"src/example.py"}',
            "preview": "--- old\\n+++ new",
            "impact": "Creates or replaces one text file.",
        },
    }


def read_payload(monkeypatch: pytest.MonkeyPatch, raw: bytes) -> dict[str, object]:
    monkeypatch.setattr(approval_ui.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw)))
    return approval_ui._read_payload()


def test_reads_exact_valid_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = json.dumps(make_payload()).encode()
    payload = read_payload(monkeypatch, raw)
    assert payload["request_id"] == "request-1"


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\\xff",
        b'{"version":1,"version":1}',
        b'{"version":NaN}',
        b'{"version":1,"unexpected":true}',
    ],
)
def test_rejects_malformed_duplicate_or_unknown_payload(
    monkeypatch: pytest.MonkeyPatch, raw: bytes
) -> None:
    with pytest.raises((ValueError, UnicodeDecodeError, json.JSONDecodeError)):
        read_payload(monkeypatch, raw)


def test_rejects_oversized_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="too large"):
        read_payload(monkeypatch, b"x" * (approval_ui._MAX_INPUT_BYTES + 1))


def test_rejects_non_finite_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = make_payload()
    payload["expires_at"] = float("inf")
    with pytest.raises(ValueError, match="Non-finite"):
        read_payload(monkeypatch, json.dumps(payload).encode())


def test_rejects_wrong_capability_length(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = make_payload()
    payload["secret"] = base64.b64encode(b"short").decode()
    with pytest.raises(ValueError, match="capability"):
        read_payload(monkeypatch, json.dumps(payload).encode())


def test_rejects_non_string_display_content(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = make_payload()
    payload["display"]["preview"] = {"html": "<script>bad()</script>"}  # type: ignore[index]
    with pytest.raises(ValueError, match="display field"):
        read_payload(monkeypatch, json.dumps(payload).encode())
