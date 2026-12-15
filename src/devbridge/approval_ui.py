"""Tkinter child process for one explicit, user-controlled approval decision."""
from __future__ import annotations

import argparse
import base64
import json
import math
import sys
import time
from datetime import datetime
from typing import Any

from devbridge.approval_protocol import MAX_FRAME_BYTES, sign_decision

_MAX_INPUT_BYTES = 128 * 1024
_REQUIRED_ROOT = {"version", "request_id", "nonce", "expires_at", "secret", "display"}
_REQUIRED_DISPLAY = {
    "operation", "target", "effect", "resource_fingerprint", "workspace", "client_id", "session_id",
    "arguments", "preview", "impact",
}


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON keys are not allowed.")
        result[key] = value
    return result


def _read_payload() -> dict[str, Any]:
    raw = sys.stdin.buffer.read(_MAX_INPUT_BYTES + 1)
    if not raw or len(raw) > _MAX_INPUT_BYTES:
        raise ValueError("Approval request payload is empty or too large.")
    payload = json.loads(
        raw.decode("utf-8", errors="strict"),
        object_pairs_hook=_unique_object,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Non-finite JSON values are not allowed.")),
    )
    if not isinstance(payload, dict) or set(payload) != _REQUIRED_ROOT:
        raise ValueError("Approval request payload has an invalid schema.")
    if payload["version"] != 1 or isinstance(payload["version"], bool):
        raise ValueError("Unsupported approval UI payload version.")
    display = payload["display"]
    if not isinstance(display, dict) or set(display) != _REQUIRED_DISPLAY:
        raise ValueError("Approval display payload has an invalid schema.")
    for key, value in display.items():
        if not isinstance(value, str):
            raise ValueError(f"Approval display field {key} is invalid.")
    if not isinstance(payload["request_id"], str) or not isinstance(payload["nonce"], str):
        raise ValueError("Approval request identity is invalid.")
    if (
        not isinstance(payload["expires_at"], (int, float))
        or isinstance(payload["expires_at"], bool)
        or not math.isfinite(float(payload["expires_at"]))
    ):
        raise ValueError("Approval expiry is invalid.")
    if not payload["request_id"] or len(payload["request_id"]) > 256:
        raise ValueError("Approval request identity is invalid.")
    if not payload["nonce"] or len(payload["nonce"]) > 256:
        raise ValueError("Approval request identity is invalid.")
    if any(ord(char) < 0x20 for char in payload["request_id"] + payload["nonce"]):
        raise ValueError("Approval request identity is invalid.")
    if any(len(value) > 64 * 1024 for value in display.values()):
        raise ValueError("Approval display field exceeds the size limit.")
    if not isinstance(payload["secret"], str):
        raise ValueError("Approval capability is invalid.")
    secret = base64.b64decode(payload["secret"], validate=True)
    if len(secret) != 32:
        raise ValueError("Approval capability is invalid.")
    return payload


def _send_decision(pipe_name: str, payload: dict[str, Any], decision: str) -> None:
    import win32file
    import win32pipe

    remaining = max(0, int((float(payload["expires_at"]) - time.time()) * 1000))
    if remaining <= 0:
        raise TimeoutError("This approval request has expired.")
    win32pipe.WaitNamedPipe(pipe_name, remaining)
    handle = win32file.CreateFile(
        pipe_name,
        win32file.GENERIC_WRITE | win32file.GENERIC_READ,
        0,
        None,
        win32file.OPEN_EXISTING,
        0,
        None,
    )
    try:
        win32pipe.SetNamedPipeHandleState(handle, win32pipe.PIPE_READMODE_MESSAGE, None, None)
        secret = base64.b64decode(payload["secret"], validate=True)
        frame = sign_decision(
            secret,
            request_id=payload["request_id"],
            nonce=payload["nonce"],
            decision=decision,
        )
        if len(frame) > MAX_FRAME_BYTES:
            raise ValueError("Decision frame exceeds the size limit.")
        status, _written = win32file.WriteFile(handle, frame)
        if status not in (0, None):
            raise OSError("Could not send the approval decision.")
        status, acknowledgement = win32file.ReadFile(handle, 16)
        if status not in (0, None) or acknowledgement != b"OK":
            raise OSError("The approval server did not acknowledge the decision.")
    finally:
        win32file.CloseHandle(handle)


def _run_ui(pipe_name: str, payload: dict[str, Any]) -> int:
    import tkinter as tk

    display = payload["display"]
    root = tk.Tk()
    root.title("DevBridge — Approval required")
    root.geometry("760x720")
    root.minsize(560, 480)
    root.protocol("WM_DELETE_WINDOW", root.destroy)

    heading = tk.Label(root, text="Review this exact operation", font=("Segoe UI", 15, "bold"), anchor="w")
    heading.pack(fill="x", padx=16, pady=(16, 8))
    expiry_label = tk.Label(root, text="", anchor="w", foreground="#8a4b08")
    expiry_label.pack(fill="x", padx=16, pady=(0, 8))

    text_frame = tk.Frame(root)
    text_frame.pack(fill="both", expand=True, padx=16, pady=8)
    scrollbar = tk.Scrollbar(text_frame)
    scrollbar.pack(side="right", fill="y")
    details = tk.Text(
        text_frame, wrap="word", yscrollcommand=scrollbar.set,
        font=("Consolas", 10), padx=10, pady=10, state="normal",
    )
    details.pack(side="left", fill="both", expand=True)
    scrollbar.config(command=details.yview)

    sections = [
        ("ACTION", display["operation"]),
        ("TARGET", display["target"]),
        ("OPERATION EFFECT", display["effect"]),
        ("EXPECTED RESOURCE FINGERPRINT", display["resource_fingerprint"]),
        ("WORKSPACE", display["workspace"]),
        ("REQUESTING CLIENT", display["client_id"]),
        ("SESSION", display["session_id"]),
        ("EXACT ARGUMENTS", display["arguments"]),
        ("PREVIEW / DIFF", display["preview"]),
        ("IMPACT", display["impact"]),
    ]
    for label, value in sections:
        details.insert("end", f"{label}\n{'=' * len(label)}\n{value}\n\n")
    details.configure(state="disabled")

    status = tk.Label(root, text="No action will occur unless Approve is clicked.", anchor="w")
    status.pack(fill="x", padx=16, pady=(0, 8))
    button_frame = tk.Frame(root)
    button_frame.pack(fill="x", padx=16, pady=(0, 16))
    decided = {"value": False}

    def choose(decision: str) -> None:
        if decided["value"]:
            return
        if time.time() >= float(payload["expires_at"]):
            status.config(text="This request has expired. No operation was approved.")
            approve_button.config(state="disabled")
            reject_button.config(state="disabled")
            return
        decided["value"] = True
        approve_button.config(state="disabled")
        reject_button.config(state="disabled")
        try:
            _send_decision(pipe_name, payload, decision)
        except Exception as exc:
            status.config(text=f"Decision was not accepted: {type(exc).__name__}. The operation remains unapproved.")
            decided["value"] = False
            if time.time() < float(payload["expires_at"]):
                approve_button.config(state="normal")
                reject_button.config(state="normal")
            return
        status.config(text="Decision received by DevBridge.")
        root.after(250, root.destroy)

    reject_button = tk.Button(button_frame, text="Reject", width=16, command=lambda: choose("reject"))
    reject_button.pack(side="right", padx=(8, 0))
    approve_button = tk.Button(
        button_frame, text="Approve this exact operation", width=28,
        command=lambda: choose("approve"),
    )
    approve_button.pack(side="right")

    def update_expiry() -> None:
        remaining = max(0, int(float(payload["expires_at"]) - time.time()))
        expiry_label.config(
            text=f"Expires at {datetime.fromtimestamp(float(payload['expires_at'])).strftime('%H:%M:%S')} — {remaining}s remaining"
        )
        if remaining <= 0:
            approve_button.config(state="disabled")
            reject_button.config(state="disabled")
            status.config(text="This request has expired. No operation was approved.")
            root.after(500, root.destroy)
        else:
            root.after(1000, update_expiry)

    root.focus_set()
    update_expiry()
    root.mainloop()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pipe", required=True)
    args = parser.parse_args()
    try:
        payload = _read_payload()
        return _run_ui(args.pipe, payload)
    except Exception as exc:
        # Never print the request payload, capability, or workspace content.
        print(f"DevBridge approval UI failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
