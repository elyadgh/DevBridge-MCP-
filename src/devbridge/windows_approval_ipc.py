"""Windows-only trusted approval UI launcher and named-pipe decision adapter.

The module is safe to import on non-Windows platforms. Windows APIs are loaded lazily.
No MCP tool should call this module directly; it is an internal application adapter.
"""
from __future__ import annotations

import json
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any

from devbridge.approval_protocol import MAX_FRAME_BYTES, generate_nonce, verify_decision_frame
from devbridge.approvals import ApprovalRecord, ApprovalState, ApprovalStore

MAX_UI_PAYLOAD_BYTES = 128 * 1024
DEFAULT_UI_TIMEOUT_SECONDS = 120


class ApprovalIPCError(RuntimeError):
    """The trusted local approval interaction could not be completed safely."""


@dataclass(frozen=True, slots=True)
class ApprovalPresentation:
    """Plain-text context displayed to the user; never supplied by an MCP caller."""
    target: str
    effect: str
    preview: str
    impact: str

    def __post_init__(self) -> None:
        for name, value, limit in (
            ("target", self.target, 4096),
            ("effect", self.effect, 2048),
            ("preview", self.preview, 64 * 1024),
            ("impact", self.impact, 8192),
        ):
            if not isinstance(value, str) or len(value) > limit:
                raise ValueError(f"Approval presentation {name} is invalid.")


def _windows_modules() -> tuple[Any, ...]:
    if sys.platform != "win32":
        raise ApprovalIPCError("The trusted approval UI adapter is currently Windows-only.")
    try:
        import pywintypes
        import win32api
        import win32con
        import win32event
        import win32file
        import win32pipe
        import win32security
        import winerror
    except ImportError as exc:
        raise ApprovalIPCError("The Windows approval dependency pywin32 is unavailable.") from exc
    return (pywintypes, win32api, win32con, win32event, win32file, win32pipe, win32security, winerror)


def _current_user_sid(win32api: Any, win32security: Any) -> Any:
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        return win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    finally:
        win32api.CloseHandle(token)


def _build_pipe_security(win32api: Any, win32con: Any, win32security: Any, pywintypes: Any):
    """Return an explicit non-inheritable DACL for the interactive user and SYSTEM."""
    user_sid = _current_user_sid(win32api, win32security)
    system_sid = win32security.LookupAccountName("", "SYSTEM")[0]
    acl = pywintypes.ACL()
    access = win32con.GENERIC_READ | win32con.GENERIC_WRITE
    acl.AddAccessAllowedAce(acl.GetAclRevision(), access, user_sid)
    acl.AddAccessAllowedAce(acl.GetAclRevision(), access, system_sid)
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.bInheritHandle = False
    attributes.SetSecurityDescriptorDacl(1, acl, 0)
    return attributes, acl, user_sid, system_sid


def _pipe_mode(win32pipe: Any) -> int:
    return (
        win32pipe.PIPE_TYPE_MESSAGE
        | win32pipe.PIPE_READMODE_MESSAGE
        | win32pipe.PIPE_WAIT
        | win32pipe.PIPE_REJECT_REMOTE_CLIENTS
    )


def _create_server_pipe(modules: tuple[Any, ...], pipe_name: str):
    _, win32api, win32con, _, _, win32pipe, win32security, _ = modules
    pywintypes = modules[0]
    attributes, _, _, _ = _build_pipe_security(win32api, win32con, win32security, pywintypes)
    open_mode = (
        win32pipe.PIPE_ACCESS_DUPLEX
        | win32con.FILE_FLAG_OVERLAPPED
        | win32pipe.FILE_FLAG_FIRST_PIPE_INSTANCE
    )
    return win32pipe.CreateNamedPipe(
        pipe_name, open_mode, _pipe_mode(win32pipe), 1,
        MAX_FRAME_BYTES + 1, MAX_FRAME_BYTES + 1, 0, attributes
    )


def _wait_for_connection(pipe: Any, process_handle: Any, timeout_ms: int, modules: tuple[Any, ...]) -> bool:
    pywintypes, win32api, _, win32event, _, win32pipe, _, winerror = modules
    event = win32event.CreateEvent(None, True, False, None)
    overlapped = pywintypes.OVERLAPPED()
    overlapped.hEvent = event
    try:
        try:
            result = win32pipe.ConnectNamedPipe(pipe, overlapped)
        except pywintypes.error as exc:
            if exc.winerror in (winerror.ERROR_IO_PENDING, winerror.ERROR_PIPE_CONNECTED):
                result = exc.winerror
            else:
                raise ApprovalIPCError("Could not accept the approval UI pipe connection.") from exc
        if result == winerror.ERROR_PIPE_CONNECTED:
            win32event.SetEvent(event)
        elif result not in (None, 0, winerror.ERROR_IO_PENDING):
            raise ApprovalIPCError("The approval UI pipe returned an unexpected connection status.")
        if result == winerror.ERROR_IO_PENDING:
            wait_result = win32event.WaitForMultipleObjects((event, process_handle), False, max(0, timeout_ms))
            if wait_result in (win32event.WAIT_OBJECT_0 + 1, win32event.WAIT_TIMEOUT):
                _cancel_and_drain(pipe, event, overlapped, modules)
                return False
            if wait_result != win32event.WAIT_OBJECT_0:
                raise ApprovalIPCError("The approval UI connection wait failed.")
            win32pipe.GetOverlappedResult(pipe, overlapped, False)
        return True
    finally:
        win32api.CloseHandle(event)


def _cancel_and_drain(pipe: Any, event: Any, overlapped: Any, modules: tuple[Any, ...]) -> None:
    """Cancel this thread's pending pipe I/O and retire its OVERLAPPED before cleanup."""
    win32file, win32event, win32pipe = modules[4], modules[3], modules[5]
    try:
        win32file.CancelIo(pipe)
    except Exception:
        pass
    try:
        win32event.WaitForSingleObject(event, win32event.INFINITE)
    except Exception:
        return
    try:
        win32pipe.GetOverlappedResult(pipe, overlapped, False)
    except Exception:
        pass


def _verify_client_pid(pipe: Any, *, expected_pid: int, modules: tuple[Any, ...]) -> None:
    win32pipe = modules[5]
    try:
        actual_pid = win32pipe.GetNamedPipeClientProcessId(pipe)
    except Exception as exc:
        raise ApprovalIPCError("Could not identify the named-pipe client process.") from exc
    if actual_pid != expected_pid:
        raise ApprovalIPCError("The named-pipe client is not the launched approval UI process.")


def _verify_client_sid(pipe: Any, *, expected_sid: Any, modules: tuple[Any, ...]) -> None:
    """Verify the client token only after reading its first pipe message."""
    win32api, win32security = modules[1], modules[6]
    impersonated = False
    token = None
    try:
        win32security.ImpersonateNamedPipeClient(pipe)
        impersonated = True
        token = win32security.OpenThreadToken(
            win32api.GetCurrentThread(), win32security.TOKEN_QUERY, True
        )
        actual_sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        if win32security.ConvertSidToStringSid(actual_sid) != win32security.ConvertSidToStringSid(expected_sid):
            raise ApprovalIPCError("The named-pipe client belongs to an unexpected Windows user.")
    except ApprovalIPCError:
        raise
    except Exception as exc:
        raise ApprovalIPCError("Could not verify the named-pipe client user SID.") from exc
    finally:
        if token is not None:
            win32api.CloseHandle(token)
        if impersonated:
            win32security.RevertToSelf()


def _read_one_message(
    pipe: Any,
    process_handle: Any,
    timeout_ms: int,
    modules: tuple[Any, ...],
) -> bytes:
    pywintypes, win32api, _, win32event, win32file, win32pipe, _, winerror = modules
    event = win32event.CreateEvent(None, True, False, None)
    overlapped = pywintypes.OVERLAPPED()
    overlapped.hEvent = event
    buffer = win32file.AllocateReadBuffer(MAX_FRAME_BYTES + 1)
    try:
        try:
            status, result_buffer = win32file.ReadFile(pipe, buffer, overlapped)
        except Exception as exc:
            raise ApprovalIPCError("Could not read the approval UI response.") from exc
        if status == winerror.ERROR_MORE_DATA:
            raise ApprovalIPCError("The approval UI response exceeded the frame limit.")
        if status == winerror.ERROR_IO_PENDING:
            wait_result = win32event.WaitForMultipleObjects(
                (event, process_handle), False, max(0, timeout_ms)
            )
            if wait_result != win32event.WAIT_OBJECT_0:
                _cancel_and_drain(pipe, event, overlapped, modules)
                raise ApprovalIPCError("The approval UI did not complete its response before timeout.")
        elif status not in (0, None):
            raise ApprovalIPCError("The approval UI response returned an invalid I/O status.")
        try:
            bytes_read = win32pipe.GetOverlappedResult(pipe, overlapped, False)
        except Exception as exc:
            raise ApprovalIPCError("The approval UI response could not be finalized.") from exc
        if bytes_read <= 0 or bytes_read > MAX_FRAME_BYTES:
            raise ApprovalIPCError("The approval UI response was empty or exceeded the frame limit.")
        _first, total_available, _remaining = win32pipe.PeekNamedPipe(pipe, 1)
        if total_available:
            raise ApprovalIPCError("The approval UI sent more than one response message.")
        return bytes(result_buffer[:bytes_read])
    finally:
        win32api.CloseHandle(event)


def _write_ack(
    pipe: Any,
    process_handle: Any,
    timeout_ms: int,
    modules: tuple[Any, ...],
) -> None:
    pywintypes, win32api, _, win32event, win32file, win32pipe, _, winerror = modules
    event = win32event.CreateEvent(None, True, False, None)
    overlapped = pywintypes.OVERLAPPED()
    overlapped.hEvent = event
    try:
        try:
            status, _written = win32file.WriteFile(pipe, b"OK", overlapped)
        except Exception as exc:
            raise ApprovalIPCError("Could not acknowledge the verified approval response.") from exc
        if status == winerror.ERROR_IO_PENDING:
            wait_result = win32event.WaitForMultipleObjects(
                (event, process_handle), False, max(0, timeout_ms)
            )
            if wait_result != win32event.WAIT_OBJECT_0:
                _cancel_and_drain(pipe, event, overlapped, modules)
                raise ApprovalIPCError("The approval UI did not receive the decision acknowledgement.")
            try:
                win32pipe.GetOverlappedResult(pipe, overlapped, False)
            except Exception as exc:
                raise ApprovalIPCError("The approval acknowledgement could not be finalized.") from exc
        elif status not in (0, None):
            raise ApprovalIPCError("The approval acknowledgement returned an invalid I/O status.")
    finally:
        win32api.CloseHandle(event)


def _ui_payload(record: ApprovalRecord, presentation: ApprovalPresentation, nonce: str, secret: bytes) -> bytes:
    data = {
        "version": 1,
        "request_id": record.request_id,
        "nonce": nonce,
        "expires_at": record.expires_at,
        "secret": __import__("base64").b64encode(secret).decode("ascii"),
        "display": {
            "operation": record.operation,
            "target": presentation.target,
            "effect": presentation.effect,
            "resource_fingerprint": record.resource_fingerprint,
            "workspace": record.workspace,
            "client_id": record.client_id,
            "session_id": record.session_id,
            "arguments": json.dumps(record.arguments, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False),
            "preview": presentation.preview,
            "impact": presentation.impact,
        },
    }
    try:
        encoded = json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ApprovalIPCError("The approval display payload is not valid JSON.") from exc
    if len(encoded) > MAX_UI_PAYLOAD_BYTES:
        raise ApprovalIPCError("The approval display payload exceeds the size limit.")
    return encoded


def request_trusted_approval(
    store: ApprovalStore,
    record: ApprovalRecord,
    presentation: ApprovalPresentation,
    *,
    timeout_seconds: int = DEFAULT_UI_TIMEOUT_SECONDS,
) -> ApprovalRecord:
    """Show one approval request and record only an authenticated local UI decision.

    This is an internal application API, not an MCP tool. Closing the window, a child
    crash, a bad IPC response, or an identity mismatch can never approve the request.
    """
    if sys.platform != "win32":
        raise ApprovalIPCError("Trusted approval is available only on Windows in this phase.")
    current_record = store.get_request(record.request_id)
    if current_record.state is not ApprovalState.PENDING or current_record != record:
        raise ApprovalIPCError("The approval record changed before it could be displayed.")
    record = current_record
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= 600:
        raise ValueError("timeout_seconds must be an integer between 1 and 600.")

    modules = _windows_modules()
    _, win32api, win32con, _, _, _, win32security, _ = modules
    expected_sid = _current_user_sid(win32api, win32security)
    nonce = generate_nonce()
    secret = secrets.token_bytes(32)
    pipe_name = r"\\.\pipe\DevBridge-Approval-" + secrets.token_hex(24)
    payload = _ui_payload(record, presentation, nonce, secret)
    pipe = process = process_handle = None
    try:
        pipe = _create_server_pipe(modules, pipe_name)
        command = [sys.executable, "-m", "devbridge.approval_ui", "--pipe", pipe_name]
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if process.stdin is None:
            raise ApprovalIPCError("Could not establish the private approval UI input channel.")
        process.stdin.write(payload)
        process.stdin.close()
        process_handle = win32api.OpenProcess(win32con.SYNCHRONIZE, False, process.pid)

        remaining = min(float(timeout_seconds), max(0.0, record.expires_at - time.time()))
        connected = _wait_for_connection(pipe, process_handle, int(remaining * 1000), modules)
        if not connected:
            child_exit_code = process.poll()
            if child_exit_code is not None and child_exit_code != 0:
                raise ApprovalIPCError("The approval UI child process failed before a decision was received.")
            if child_exit_code is None:
                process.terminate()
            if time.time() >= record.expires_at:
                return store.get_request(record.request_id)
            return store.decide(record.request_id, approved=False)

        if process.poll() is not None:
            raise ApprovalIPCError("The approval UI process exited before sending its decision.")
        _verify_client_pid(pipe, expected_pid=process.pid, modules=modules)
        frame = _read_one_message(
            pipe, process_handle, int(remaining * 1000), modules
        )
        if process.poll() is not None:
            raise ApprovalIPCError("The approval UI process exited before verification completed.")
        _verify_client_sid(pipe, expected_sid=expected_sid, modules=modules)
        decision = verify_decision_frame(
            frame, secret=secret, expected_request_id=record.request_id,
            expected_nonce=nonce, expires_at=record.expires_at,
        )
        current_record = store.get_request(record.request_id)
        if current_record.state is not ApprovalState.PENDING or current_record != record:
            raise ApprovalIPCError("The approval record changed while the user was reviewing it.")
        updated = store.decide(record.request_id, approved=(decision == "approve"))
        _write_ack(pipe, process_handle, int(remaining * 1000), modules)
        return updated
    except Exception as exc:
        try:
            current = store.get_request(record.request_id)
            if current.state is ApprovalState.PENDING and time.time() < current.expires_at:
                return store.decide(record.request_id, approved=False)
        except Exception:
            pass
        if isinstance(exc, ApprovalIPCError):
            raise
        raise ApprovalIPCError("The trusted approval interaction failed closed.") from exc
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
        if process_handle is not None:
            win32api.CloseHandle(process_handle)
        if pipe is not None:
            win32api.CloseHandle(pipe)
