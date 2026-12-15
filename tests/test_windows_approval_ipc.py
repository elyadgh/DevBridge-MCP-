from __future__ import annotations

import secrets
import subprocess
import sys

import pytest

from devbridge.windows_approval_ipc import (
    _build_pipe_security,
    _create_server_pipe,
    _pipe_mode,
    _read_one_message,
    _write_ack,
    _verify_client_pid,
    _verify_client_sid,
    _wait_for_connection,
    ApprovalIPCError,
    _windows_modules,
)


pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows named-pipe integration tests")


def test_pipe_mode_explicitly_rejects_remote_clients() -> None:
    modules = _windows_modules()
    win32pipe = modules[5]
    assert _pipe_mode(win32pipe) & win32pipe.PIPE_REJECT_REMOTE_CLIENTS


def test_pipe_dacl_contains_only_interactive_user_and_system() -> None:
    pywintypes, win32api, win32con, _, _, _, win32security, _ = _windows_modules()
    _attributes, acl, user_sid, system_sid = _build_pipe_security(
        win32api, win32con, win32security, pywintypes
    )
    assert acl.GetAceCount() == 2
    ace_sids = [acl.GetAce(index)[2] for index in range(acl.GetAceCount())]
    sid_strings = [win32security.ConvertSidToStringSid(sid) for sid in ace_sids]
    assert win32security.ConvertSidToStringSid(user_sid) in sid_strings
    assert win32security.ConvertSidToStringSid(system_sid) in sid_strings


def test_real_named_pipe_checks_launched_pid_and_impersonated_sid() -> None:
    modules = _windows_modules()
    win32api, win32con, win32file = modules[1], modules[2], modules[4]
    win32security = modules[6]
    pipe_name = r"\\.\pipe\DevBridge-Test-" + secrets.token_hex(16)
    pipe = _create_server_pipe(modules, pipe_name)
    code = (
        "import sys, win32file, win32pipe; "
        "h=win32file.CreateFile(sys.argv[1], win32file.GENERIC_READ|win32file.GENERIC_WRITE, "
        "0, None, win32file.OPEN_EXISTING, 0, None); "
        "win32pipe.SetNamedPipeHandleState(h, win32pipe.PIPE_READMODE_MESSAGE, None, None); "
        "win32file.WriteFile(h, b'probe'); "
        "status,data=win32file.ReadFile(h, 16); "
        "assert status in (0,None) and data == b'OK'; "
        "win32file.CloseHandle(h)"
    )
    child = subprocess.Popen([sys.executable, "-c", code, pipe_name], close_fds=True)
    process_handle = win32api.OpenProcess(win32con.SYNCHRONIZE, False, child.pid)
    try:
        assert _wait_for_connection(pipe, process_handle, 10000, modules)
        with pytest.raises(ApprovalIPCError, match="not the launched"):
            _verify_client_pid(pipe, expected_pid=child.pid + 1, modules=modules)
        _verify_client_pid(pipe, expected_pid=child.pid, modules=modules)
        frame = _read_one_message(pipe, process_handle, 10000, modules)
        assert frame == b"probe"
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
        )
        try:
            expected_sid = win32security.GetTokenInformation(
                token, win32security.TokenUser
            )[0]
        finally:
            win32api.CloseHandle(token)
        system_sid = win32security.LookupAccountName("", "SYSTEM")[0]
        with pytest.raises(ApprovalIPCError, match="unexpected Windows user"):
            _verify_client_sid(pipe, expected_sid=system_sid, modules=modules)
        _verify_client_sid(pipe, expected_sid=expected_sid, modules=modules)
        _write_ack(pipe, process_handle, 10000, modules)
        assert child.wait(timeout=10) == 0
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        win32api.CloseHandle(process_handle)
        win32api.CloseHandle(pipe)
