"""Bounded stdout/stderr capture spike for the Windows process launcher.

This module is isolated from MCP and approval services. It reuses the suspended
launch primitives but adds a restricted inherited-handle list and bounded pipe
readers. It is still not a production process manager or OS sandbox.
"""
from __future__ import annotations

import ctypes
import os
import threading
import time
from dataclasses import dataclass
from typing import Final

from devbridge.windows_native_api import windows_api
from devbridge.windows_process_cwd_spike import WindowsWorkingDirectoryPin
from devbridge.windows_process_launch_spike import (
    CREATE_NO_WINDOW,
    CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT,
    INFINITE,
    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    MAX_ARGUMENTS,
    MAX_ARGUMENT_BYTES,
    SW_HIDE,
    STARTF_USESHOWWINDOW,
    WAIT_FAILED,
    WAIT_OBJECT_0,
    WAIT_TIMEOUT,
    WindowsProcessSpikeError,
    JobExtendedLimitInformation,
    ProcessInformation,
    StartupInfoW,
    _PinnedExecutable,
    _configure_process_apis,
    _minimal_environment,
    _verify_process_image,
)

CREATE_EXTENDED_STARTUPINFO_PRESENT: Final = 0x00080000
STARTF_USESTDHANDLES: Final = 0x00000100
HANDLE_FLAG_INHERIT: Final = 0x00000001
PROC_THREAD_ATTRIBUTE_HANDLE_LIST: Final = 0x00020002
ERROR_INSUFFICIENT_BUFFER: Final = 122
ERROR_BROKEN_PIPE: Final = 109
ERROR_NO_DATA: Final = 232
ERROR_OPERATION_ABORTED: Final = 995
PIPE_READ_CHUNK: Final = 8192
MAX_CAPTURE_BYTES: Final = 1024 * 1024


class SecurityAttributes(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_ulong),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


class StartupInfoExW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", StartupInfoW),
        ("lpAttributeList", ctypes.c_void_p),
    ]


@dataclass(frozen=True, slots=True)
class BoundedProcessIOResult:
    process_id: int
    exit_code: int
    timed_out: bool
    output_limit_exceeded: bool
    stdout: bytes
    stderr: bytes
    executable_path: str
    executable_sha256: str
    executable_file_id: str
    working_directory: str
    working_directory_identity: tuple[str, ...]


class _CaptureState:
    def __init__(self, max_output_bytes: int) -> None:
        self.max_output_bytes = max_output_bytes
        self.lock = threading.Lock()
        self.total_bytes = 0
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.limit_event = threading.Event()
        self.error_event = threading.Event()
        self.errors: list[int] = []

    def append(self, destination: bytearray, chunk: bytes) -> None:
        with self.lock:
            remaining = self.max_output_bytes - self.total_bytes
            accepted = min(remaining, len(chunk))
            if accepted:
                destination.extend(chunk[:accepted])
                self.total_bytes += accepted
            if accepted < len(chunk):
                self.limit_event.set()


def _configure_pipe_apis(kernel32) -> None:
    kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(SecurityAttributes),
        ctypes.c_ulong,
    ]
    kernel32.CreatePipe.restype = ctypes.c_int
    kernel32.SetHandleInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    kernel32.SetHandleInformation.restype = ctypes.c_int
    kernel32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = ctypes.c_int
    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.InitializeProcThreadAttributeList.restype = ctypes.c_int
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.UpdateProcThreadAttribute.restype = ctypes.c_int
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.DeleteProcThreadAttributeList.restype = None

    # The extended startup structure is larger than STARTUPINFOW.
    kernel32.CreateProcessW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.POINTER(ProcessInformation),
    ]
    kernel32.CreateProcessW.restype = ctypes.c_int


def _create_pipe(kernel32) -> tuple[int, int]:
    read_handle = ctypes.c_void_p()
    write_handle = ctypes.c_void_p()
    security = SecurityAttributes()
    security.nLength = ctypes.sizeof(SecurityAttributes)
    security.lpSecurityDescriptor = None
    security.bInheritHandle = True
    if not kernel32.CreatePipe(
        ctypes.byref(read_handle),
        ctypes.byref(write_handle),
        ctypes.byref(security),
        0,
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return int(read_handle.value), int(write_handle.value)


def _clear_inherit_flag(kernel32, handle: int) -> None:
    if not kernel32.SetHandleInformation(
        ctypes.c_void_p(handle), HANDLE_FLAG_INHERIT, 0
    ):
        raise ctypes.WinError(ctypes.get_last_error())


def _build_restricted_handle_list(kernel32, handles: tuple[int, ...]):
    size = ctypes.c_size_t()
    initialized = kernel32.InitializeProcThreadAttributeList(
        None, 1, 0, ctypes.byref(size)
    )
    error = ctypes.get_last_error()
    if initialized or error != ERROR_INSUFFICIENT_BUFFER or size.value <= 0:
        raise WindowsProcessSpikeError(
            "Could not determine the required process attribute-list size."
        )

    buffer = ctypes.create_string_buffer(size.value)
    attribute_list = ctypes.cast(buffer, ctypes.c_void_p)
    if not kernel32.InitializeProcThreadAttributeList(
        attribute_list, 1, 0, ctypes.byref(size)
    ):
        raise ctypes.WinError(ctypes.get_last_error())

    handle_array = (ctypes.c_void_p * len(handles))(
        *(ctypes.c_void_p(value) for value in handles)
    )
    if not kernel32.UpdateProcThreadAttribute(
        attribute_list,
        0,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        ctypes.cast(handle_array, ctypes.c_void_p),
        ctypes.sizeof(handle_array),
        None,
        None,
    ):
        error = ctypes.get_last_error()
        kernel32.DeleteProcThreadAttributeList(attribute_list)
        raise ctypes.WinError(error)
    return buffer, attribute_list, handle_array


def _pipe_reader(
    kernel32,
    handle: int,
    destination: bytearray,
    state: _CaptureState,
) -> None:
    while True:
        buffer = ctypes.create_string_buffer(PIPE_READ_CHUNK)
        amount = ctypes.c_ulong()
        try:
            ok = kernel32.ReadFile(
                ctypes.c_void_p(handle),
                buffer,
                PIPE_READ_CHUNK,
                ctypes.byref(amount),
                None,
            )
        except Exception:
            with state.lock:
                state.errors.append(-1)
            state.error_event.set()
            return
        if not ok:
            error = ctypes.get_last_error()
            if error in (ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_OPERATION_ABORTED):
                return
            with state.lock:
                state.errors.append(error)
            state.error_event.set()
            return
        if amount.value == 0:
            return
        state.append(destination, buffer.raw[: amount.value])
        if state.limit_event.is_set():
            return


def _close(kernel32, handle: int | None) -> None:
    if handle:
        kernel32.CloseHandle(ctypes.c_void_p(handle))


def run_bounded_output_process_spike(
    executable_path: str,
    arguments: tuple[str, ...] | list[str],
    *,
    timeout_seconds: float = 10.0,
    max_output_bytes: int = 256 * 1024,
    workspace_root: str | os.PathLike[str] | None = None,
    working_directory_relative_path: str = "",
    expected_working_directory_identity: tuple[str, ...] | None = None,
    expected_working_directory_absolute_path: str | None = None,
    expected_executable_identity: str | None = None,
    expected_executable_sha256: str | None = None,
) -> BoundedProcessIOResult:
    """Launch a pinned executable suspended with restricted stdio handles and bounded output."""
    import subprocess
    import sys

    if sys.platform != "win32":
        raise OSError("The bounded process I/O spike is available only on Windows.")
    if not isinstance(arguments, (tuple, list)) or len(arguments) > MAX_ARGUMENTS:
        raise ValueError("arguments must be a list/tuple containing at most 64 strings.")
    if any(not isinstance(item, str) or "\0" in item for item in arguments):
        raise ValueError("Each process argument must be a NUL-free string.")
    if sum(len(item.encode("utf-8", errors="strict")) for item in arguments) > MAX_ARGUMENT_BYTES:
        raise ValueError("The encoded argument vector exceeds the 16 KiB spike limit.")
    if (
        not isinstance(timeout_seconds, (int, float))
        or isinstance(timeout_seconds, bool)
        or not 0.05 <= timeout_seconds <= 30
    ):
        raise ValueError("timeout_seconds must be a number between 0.05 and 30 seconds.")
    if (
        not isinstance(max_output_bytes, int)
        or isinstance(max_output_bytes, bool)
        or not 1 <= max_output_bytes <= MAX_CAPTURE_BYTES
    ):
        raise ValueError("max_output_bytes must be between 1 byte and 1 MiB.")
    if (expected_executable_identity is None) != (expected_executable_sha256 is None):
        raise ValueError("Expected executable identity and SHA-256 must be supplied together.")
    if expected_executable_identity is not None:
        try:
            volume_hex, file_id_hex = expected_executable_identity.split(":", 1)
            if len(volume_hex) != 16 or len(file_id_hex) != 32:
                raise ValueError
            int(volume_hex, 16)
            int(file_id_hex, 16)
        except (ValueError, TypeError) as exc:
            raise ValueError("expected_executable_identity is invalid.") from exc
        if (
            not isinstance(expected_executable_sha256, str)
            or len(expected_executable_sha256) != 64
            or any(char not in "0123456789abcdef" for char in expected_executable_sha256)
        ):
            raise ValueError("expected_executable_sha256 must be a lowercase SHA-256 hex digest.")

    if expected_working_directory_absolute_path is not None and (
        not isinstance(expected_working_directory_absolute_path, str)
        or not expected_working_directory_absolute_path
    ):
        raise ValueError("expected_working_directory_absolute_path must be a non-empty string.")
    if workspace_root is None:
        if (
            working_directory_relative_path
            or expected_working_directory_identity is not None
            or expected_working_directory_absolute_path is not None
        ):
            raise ValueError("A workspace root is required when a working-directory identity is supplied.")
        working_directory_pin = None
    else:
        if (
            not isinstance(expected_working_directory_identity, tuple)
            or not expected_working_directory_identity
            or any(not isinstance(item, str) or not item for item in expected_working_directory_identity)
        ):
            raise ValueError("A complete expected working-directory identity chain is required.")
        working_directory_pin = WindowsWorkingDirectoryPin.open(
            workspace_root,
            working_directory_relative_path,
        )
        try:
            working_directory_pin.assert_identity(expected_working_directory_identity)
            if (
                expected_working_directory_absolute_path is not None
                and working_directory_pin.absolute_path != expected_working_directory_absolute_path
            ):
                raise WindowsProcessSpikeError(
                    "Working-directory absolute path changed after the approved prepare step."
                )
        except BaseException:
            working_directory_pin.close()
            raise

    try:
        pinned = _PinnedExecutable.open(executable_path)
        if (
            expected_executable_identity is not None
            and (
                pinned.identity != expected_executable_identity
                or pinned.sha256 != expected_executable_sha256
            )
        ):
            raise WindowsProcessSpikeError(
                "Executable identity or SHA-256 changed after the approved prepare step."
            )
    except BaseException:
        if "pinned" in locals():
            pinned.close()
        if working_directory_pin is not None:
            working_directory_pin.close()
        raise
    working_directory = (
        working_directory_pin.absolute_path
        if working_directory_pin is not None
        else str(pinned.path.parent)
    )
    working_directory_identity = (
        working_directory_pin.identity_chain
        if working_directory_pin is not None
        else ()
    )
    try:
        kernel32, _ = windows_api()
        _configure_process_apis(kernel32)
        _configure_pipe_apis(kernel32)
    except BaseException:
        pinned.close()
        if working_directory_pin is not None:
            working_directory_pin.close()
        raise

    stdin_read = stdin_write = None
    stdout_read = stdout_write = None
    stderr_read = stderr_write = None
    job = process = thread = None
    attribute_list = None
    attribute_buffer = None
    readers: list[threading.Thread] = []
    state = _CaptureState(max_output_bytes)
    assigned = False
    completed = False
    timed_out = False
    output_limit_exceeded = False
    exit_code = 0xFFFFFFFF
    process_id = 0

    try:
        stdin_read, stdin_write = _create_pipe(kernel32)
        stdout_read, stdout_write = _create_pipe(kernel32)
        stderr_read, stderr_write = _create_pipe(kernel32)
        _clear_inherit_flag(kernel32, stdin_write)
        _clear_inherit_flag(kernel32, stdout_read)
        _clear_inherit_flag(kernel32, stderr_read)

        attribute_buffer, attribute_list, handle_array = _build_restricted_handle_list(
            kernel32, (stdin_read, stdout_write, stderr_write)
        )

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = JobExtendedLimitInformation()
        limits.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        )
        limits.BasicLimitInformation.ActiveProcessLimit = 16
        if not kernel32.SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        # Use the native Windows path in lpApplicationName and the command line.
        command_line = subprocess.list2cmdline([str(pinned.path), *arguments])
        command_buffer = ctypes.create_unicode_buffer(command_line)
        environment = _minimal_environment()
        startup = StartupInfoExW()
        startup.StartupInfo.cb = ctypes.sizeof(StartupInfoExW)
        startup.StartupInfo.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES
        startup.StartupInfo.wShowWindow = SW_HIDE
        startup.StartupInfo.hStdInput = ctypes.c_void_p(stdin_read)
        startup.StartupInfo.hStdOutput = ctypes.c_void_p(stdout_write)
        startup.StartupInfo.hStdError = ctypes.c_void_p(stderr_write)
        startup.lpAttributeList = attribute_list
        info = ProcessInformation()
        flags = (
            CREATE_SUSPENDED
            | CREATE_NO_WINDOW
            | CREATE_UNICODE_ENVIRONMENT
            | CREATE_EXTENDED_STARTUPINFO_PRESENT
        )
        created = kernel32.CreateProcessW(
            str(pinned.path),
            command_buffer,
            None,
            None,
            True,
            flags,
            ctypes.cast(environment, ctypes.c_void_p),
            working_directory,
            ctypes.byref(startup),
            ctypes.byref(info),
        )
        kernel32.DeleteProcThreadAttributeList(attribute_list)
        attribute_list = None
        attribute_buffer = None
        if not created:
            raise ctypes.WinError(ctypes.get_last_error())

        process = int(info.hProcess)
        thread = int(info.hThread)
        process_id = int(info.dwProcessId)

        # Parent must close all child-side handles immediately. Closing stdin's
        # write end gives the child EOF; stdout/stderr writers belong to the child.
        for handle in (stdin_read, stdin_write, stdout_write, stderr_write):
            _close(kernel32, handle)
        stdin_read = stdin_write = stdout_write = stderr_write = None

        _verify_process_image(kernel32, process, pinned)
        if not kernel32.AssignProcessToJobObject(job, ctypes.c_void_p(process)):
            raise ctypes.WinError(ctypes.get_last_error())
        assigned = True

        stdout_thread = threading.Thread(
            target=_pipe_reader,
            args=(kernel32, stdout_read, state.stdout, state),
            daemon=True,
            name="devbridge-stdout-reader",
        )
        stderr_thread = threading.Thread(
            target=_pipe_reader,
            args=(kernel32, stderr_read, state.stderr, state),
            daemon=True,
            name="devbridge-stderr-reader",
        )
        readers.extend((stdout_thread, stderr_thread))
        stdout_thread.start()
        stderr_thread.start()

        previous_suspend_count = kernel32.ResumeThread(ctypes.c_void_p(thread))
        if previous_suspend_count == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())
        if previous_suspend_count != 1:
            raise WindowsProcessSpikeError(
                "Primary thread did not have the expected single suspended state."
            )

        deadline = time.monotonic() + timeout_seconds
        termination_reason = None
        while True:
            if state.limit_event.is_set():
                termination_reason = "output_limit"
                output_limit_exceeded = True
                break
            if state.error_event.is_set():
                termination_reason = "pipe_error"
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                termination_reason = "timeout"
                timed_out = True
                break
            wait_ms = max(1, min(50, int(remaining * 1000)))
            wait = kernel32.WaitForSingleObject(ctypes.c_void_p(process), wait_ms)
            if wait == WAIT_OBJECT_0:
                break
            if wait == WAIT_FAILED:
                raise ctypes.WinError(ctypes.get_last_error())
            if wait != WAIT_TIMEOUT:
                raise WindowsProcessSpikeError("Unexpected process wait result.")

        if termination_reason:
            process_signaled = (
                kernel32.WaitForSingleObject(ctypes.c_void_p(process), 0) == WAIT_OBJECT_0
            )
            if not process_signaled:
                if not kernel32.TerminateJobObject(job, 0xDEAD):
                    raise ctypes.WinError(ctypes.get_last_error())
                wait = kernel32.WaitForSingleObject(ctypes.c_void_p(process), INFINITE)
                if wait != WAIT_OBJECT_0:
                    raise WindowsProcessSpikeError("Process did not terminate with its Job Object.")

        code = ctypes.c_ulong()
        if not kernel32.GetExitCodeProcess(ctypes.c_void_p(process), ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        exit_code = int(code.value)
        completed = True

        # Closing the job kills descendants that outlive the root process and
        # closes their inherited pipe writers so both readers can reach EOF.
        if not kernel32.CloseHandle(job):
            raise ctypes.WinError(ctypes.get_last_error())
        job = None
        for reader in readers:
            reader.join(timeout=5)
        if any(reader.is_alive() for reader in readers):
            raise WindowsProcessSpikeError("A bounded output reader did not stop after Job Object closure.")
        if state.errors:
            raise WindowsProcessSpikeError(
                "A stdout/stderr pipe reader failed with Win32 error "
                + ", ".join(str(value) for value in state.errors)
            )

        return BoundedProcessIOResult(
            process_id=process_id,
            exit_code=exit_code,
            timed_out=timed_out,
            output_limit_exceeded=output_limit_exceeded,
            stdout=bytes(state.stdout),
            stderr=bytes(state.stderr),
            executable_path=str(pinned.path),
            executable_sha256=pinned.sha256,
            executable_file_id=pinned.identity,
            working_directory=working_directory,
            working_directory_identity=working_directory_identity,
        )
    finally:
        if process and not completed:
            if assigned and job:
                kernel32.TerminateJobObject(job, 0xDEAD)
            else:
                kernel32.TerminateProcess(ctypes.c_void_p(process), 0xDEAD)
            kernel32.WaitForSingleObject(ctypes.c_void_p(process), INFINITE)
        if attribute_list:
            kernel32.DeleteProcThreadAttributeList(attribute_list)
        if job:
            kernel32.CloseHandle(job)
        for reader in readers:
            reader.join(timeout=5)
        for handle in (
            stdin_read,
            stdin_write,
            stdout_read,
            stdout_write,
            stderr_read,
            stderr_write,
        ):
            _close(kernel32, handle)
        if thread:
            kernel32.CloseHandle(ctypes.c_void_p(thread))
        if process:
            kernel32.CloseHandle(ctypes.c_void_p(process))
        pinned.close()
        if working_directory_pin is not None:
            working_directory_pin.close()
