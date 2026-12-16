"""Isolated Windows suspended-process and Job Object spike.

This module is not wired into MCP, approval services, or the server runtime. It is
an API experiment for validating suspended launch, image identity, and job cleanup.
It does not provide stdout/stderr capture or a production process sandbox.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from devbridge.windows_native_api import (
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_STANDARD,
    FILE_ATTRIBUTE_REPARSE_POINT,
    FileAttributeTagInfo,
    FileStandardInfo,
    WindowsNativeFilesystemError,
    file_identity,
    query_handle_info,
    windows_api,
)

GENERIC_READ: Final = 0x80000000
FILE_SHARE_READ: Final = 0x00000001
OPEN_EXISTING: Final = 3
FILE_FLAG_OPEN_REPARSE_POINT: Final = 0x00200000
FILE_FLAG_SEQUENTIAL_SCAN: Final = 0x08000000
FILE_BEGIN: Final = 0
CREATE_SUSPENDED: Final = 0x00000004
CREATE_NO_WINDOW: Final = 0x08000000
CREATE_UNICODE_ENVIRONMENT: Final = 0x00000400
STARTF_USESHOWWINDOW: Final = 0x00000001
SW_HIDE: Final = 0
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: Final = 9
JOB_OBJECT_LIMIT_ACTIVE_PROCESS: Final = 0x00000008
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Final = 0x00002000
WAIT_OBJECT_0: Final = 0x00000000
WAIT_TIMEOUT: Final = 0x00000102
WAIT_FAILED: Final = 0xFFFFFFFF
INFINITE: Final = 0xFFFFFFFF
STILL_ACTIVE: Final = 259
MAX_ARGUMENTS: Final = 64
MAX_ARGUMENT_BYTES: Final = 16 * 1024
MAX_EXECUTABLE_BYTES: Final = 512 * 1024 * 1024


class WindowsProcessSpikeError(RuntimeError):
    """The isolated Windows process-launch experiment failed closed."""


class StartupInfoW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_ulong),
        ("dwY", ctypes.c_ulong),
        ("dwXSize", ctypes.c_ulong),
        ("dwYSize", ctypes.c_ulong),
        ("dwXCountChars", ctypes.c_ulong),
        ("dwYCountChars", ctypes.c_ulong),
        ("dwFillAttribute", ctypes.c_ulong),
        ("dwFlags", ctypes.c_ulong),
        ("wShowWindow", ctypes.c_ushort),
        ("cbReserved2", ctypes.c_ushort),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_ulong),
        ("dwThreadId", ctypes.c_ulong),
    ]


class JobBasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_ulong),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_ulong),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_ulong),
        ("SchedulingClass", ctypes.c_ulong),
    ]


class JobIoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class JobExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JobBasicLimitInformation),
        ("IoInfo", JobIoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


@dataclass(frozen=True, slots=True)
class ProcessLaunchSpikeResult:
    process_id: int
    exit_code: int
    timed_out: bool
    executable_path: str
    executable_sha256: str
    executable_file_id: str


class _PinnedExecutable:
    """Hold an executable HANDLE that denies ordinary write/delete replacement."""

    def __init__(self, path: Path, handle: int, digest: str, identity: str) -> None:
        self.path = path
        self.handle = handle
        self.sha256 = digest
        self.identity = identity

    @classmethod
    def open(cls, path: str | os.PathLike[str]) -> "_PinnedExecutable":
        kernel32, _ = windows_api()
        selected = Path(path)
        if not selected.is_absolute():
            raise ValueError("The executable path must be absolute.")
        absolute = Path(os.path.abspath(selected))
        resolved = absolute.resolve(strict=True)
        if os.path.normcase(os.path.normpath(str(absolute))) != os.path.normcase(
            os.path.normpath(str(resolved))
        ):
            raise WindowsNativeFilesystemError(
                "Executable path contains a symlink or another resolved path component."
            )
        if not resolved.is_file():
            raise ValueError("The configured executable must be an existing regular file.")

        kernel32.ReadFile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_void_p,
        ]
        kernel32.ReadFile.restype = ctypes.c_int
        kernel32.SetFilePointerEx.argtypes = [
            ctypes.c_void_p,
            ctypes.c_longlong,
            ctypes.POINTER(ctypes.c_longlong),
            ctypes.c_ulong,
        ]
        kernel32.SetFilePointerEx.restype = ctypes.c_int
        kernel32.GetFileSizeEx.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_longlong),
        ]
        kernel32.GetFileSizeEx.restype = ctypes.c_int

        handle = kernel32.CreateFileW(
            str(resolved),
            GENERIC_READ,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
            None,
        )
        if handle in (None, 0, ctypes.c_void_p(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())

        try:
            tag = query_handle_info(handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo)
            standard = query_handle_info(handle, FILE_INFO_CLASS_STANDARD, FileStandardInfo)
            identity = file_identity(handle)
            if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
                raise WindowsNativeFilesystemError("Executable is a reparse point.")
            if standard.Directory or standard.NumberOfLinks != 1:
                raise WindowsNativeFilesystemError(
                    "Executable must be a regular file with exactly one hard link."
                )

            size = ctypes.c_longlong()
            if not kernel32.GetFileSizeEx(ctypes.c_void_p(handle), ctypes.byref(size)):
                raise ctypes.WinError(ctypes.get_last_error())
            if size.value <= 0 or size.value > MAX_EXECUTABLE_BYTES:
                raise WindowsNativeFilesystemError("Executable size is outside the spike limit.")

            if not kernel32.SetFilePointerEx(
                ctypes.c_void_p(handle), 0, None, FILE_BEGIN
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            digest = hashlib.sha256()
            remaining = size.value
            while remaining:
                amount = min(1024 * 1024, remaining)
                buffer = ctypes.create_string_buffer(amount)
                read = ctypes.c_ulong()
                if not kernel32.ReadFile(
                    ctypes.c_void_p(handle),
                    buffer,
                    amount,
                    ctypes.byref(read),
                    None,
                ):
                    raise ctypes.WinError(ctypes.get_last_error())
                if read.value <= 0 or read.value > amount:
                    raise WindowsNativeFilesystemError("Executable HANDLE returned an invalid read.")
                digest.update(buffer.raw[: read.value])
                remaining -= read.value

            return cls(
                resolved,
                int(handle),
                digest.hexdigest(),
                f"{identity.volume_serial:016x}:{identity.file_id.hex()}",
            )
        except BaseException:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
            raise

    def close(self) -> None:
        if self.handle:
            kernel32, _ = windows_api()
            handle, self.handle = self.handle, 0
            kernel32.CloseHandle(ctypes.c_void_p(handle))


def _normalize_image_path(value: str) -> str:
    if value.startswith("\\\\?\\"):
        value = value[4:]
    return os.path.normcase(os.path.normpath(os.path.abspath(value)))


def _configure_process_apis(kernel32) -> None:
    kernel32.CreateProcessW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.POINTER(StartupInfoW),
        ctypes.POINTER(ProcessInformation),
    ]
    kernel32.CreateProcessW.restype = ctypes.c_int
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_ulong,
    ]
    kernel32.SetInformationJobObject.restype = ctypes.c_int
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.AssignProcessToJobObject.restype = ctypes.c_int
    kernel32.ResumeThread.argtypes = [ctypes.c_void_p]
    kernel32.ResumeThread.restype = ctypes.c_ulong
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    kernel32.WaitForSingleObject.restype = ctypes.c_ulong
    kernel32.GetExitCodeProcess.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ulong),
    ]
    kernel32.GetExitCodeProcess.restype = ctypes.c_int
    kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    kernel32.TerminateJobObject.restype = ctypes.c_int
    kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    kernel32.TerminateProcess.restype = ctypes.c_int
    kernel32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_ulong),
    ]
    kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int


def _minimal_environment(executable: Path) -> ctypes.Array:
    system_root = os.environ.get("SystemRoot")
    if not system_root:
        raise WindowsProcessSpikeError("SystemRoot is unavailable; refusing to inherit the environment.")
    system32 = str(Path(system_root) / "System32")
    values = {
        "SystemRoot": system_root,
        "WINDIR": system_root,
        "TEMP": os.environ.get("TEMP", system_root),
        "TMP": os.environ.get("TMP", system_root),
        "PATH": str(executable.parent) + os.pathsep + system32,
    }
    block = "\0".join(f"{key}={values[key]}" for key in sorted(values, key=str.casefold)) + "\0\0"
    return ctypes.create_unicode_buffer(block)


def _process_image_path(kernel32, process_handle: int) -> str:
    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.c_ulong(len(buffer))
    if not kernel32.QueryFullProcessImageNameW(
        ctypes.c_void_p(process_handle), 0, buffer, ctypes.byref(length)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer.value


def _verify_process_image(kernel32, process_handle: int, pinned: _PinnedExecutable) -> None:
    observed_path = _process_image_path(kernel32, process_handle)
    if _normalize_image_path(observed_path) != _normalize_image_path(str(pinned.path)):
        raise WindowsProcessSpikeError("Suspended process image path differs from the pinned executable.")

    observed = _PinnedExecutable.open(observed_path)
    try:
        if observed.identity != pinned.identity or observed.sha256 != pinned.sha256:
            raise WindowsProcessSpikeError(
                "Suspended process image identity or SHA-256 differs from the pinned executable."
            )
    finally:
        observed.close()


def run_suspended_process_job_spike(
    executable_path: str | os.PathLike[str],
    arguments: tuple[str, ...] | list[str],
    *,
    timeout_seconds: float = 10.0,
) -> ProcessLaunchSpikeResult:
    """Launch one exact executable suspended, verify it, assign a Job Object, then resume."""
    if sys.platform != "win32":
        raise OSError("The suspended-process Job Object spike is available only on Windows.")
    if not isinstance(arguments, (tuple, list)) or len(arguments) > MAX_ARGUMENTS:
        raise ValueError("arguments must be a list/tuple containing at most 64 strings.")
    if any(not isinstance(item, str) or "\0" in item for item in arguments):
        raise ValueError("Each process argument must be a NUL-free string.")
    if sum(len(item.encode("utf-8", errors="strict")) for item in arguments) > MAX_ARGUMENT_BYTES:
        raise ValueError("The encoded argument vector exceeds the 16 KiB spike limit.")
    if not isinstance(timeout_seconds, (int, float)) or not 0.05 <= timeout_seconds <= 30:
        raise ValueError("timeout_seconds must be between 0.05 and 30 seconds.")

    pinned = _PinnedExecutable.open(executable_path)
    kernel32, _ = windows_api()
    _configure_process_apis(kernel32)
    job = None
    process = None
    thread = None
    assigned = False
    completed = False
    timed_out = False
    exit_code = 0xFFFFFFFF
    process_id = 0
    try:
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

        command_line = subprocess.list2cmdline([str(pinned.path), *arguments])
        command_buffer = ctypes.create_unicode_buffer(command_line)
        environment = _minimal_environment(pinned.path)
        startup = StartupInfoW()
        startup.cb = ctypes.sizeof(startup)
        startup.dwFlags = STARTF_USESHOWWINDOW
        startup.wShowWindow = SW_HIDE
        info = ProcessInformation()
        flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT
        created = kernel32.CreateProcessW(
            str(pinned.path),
            command_buffer,
            None,
            None,
            False,
            flags,
            ctypes.cast(environment, ctypes.c_void_p),
            str(pinned.path.parent),
            ctypes.byref(startup),
            ctypes.byref(info),
        )
        if not created:
            raise ctypes.WinError(ctypes.get_last_error())
        process = int(info.hProcess)
        thread = int(info.hThread)
        process_id = int(info.dwProcessId)

        _verify_process_image(kernel32, process, pinned)

        if not kernel32.AssignProcessToJobObject(job, ctypes.c_void_p(process)):
            raise ctypes.WinError(ctypes.get_last_error())
        assigned = True

        previous_suspend_count = kernel32.ResumeThread(ctypes.c_void_p(thread))
        if previous_suspend_count == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())
        if previous_suspend_count != 1:
            raise WindowsProcessSpikeError(
                "Primary thread did not have the expected single suspended state."
            )

        timeout_ms = max(1, int(timeout_seconds * 1000))
        wait = kernel32.WaitForSingleObject(ctypes.c_void_p(process), timeout_ms)
        if wait == WAIT_TIMEOUT:
            timed_out = True
            if not kernel32.TerminateJobObject(job, 0xDEAD):
                raise ctypes.WinError(ctypes.get_last_error())
            wait = kernel32.WaitForSingleObject(ctypes.c_void_p(process), INFINITE)
        if wait == WAIT_FAILED:
            raise ctypes.WinError(ctypes.get_last_error())
        if wait != WAIT_OBJECT_0:
            raise WindowsProcessSpikeError("Unexpected wait result from the suspended-process spike.")

        code = ctypes.c_ulong()
        if not kernel32.GetExitCodeProcess(ctypes.c_void_p(process), ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        exit_code = int(code.value)
        if exit_code == STILL_ACTIVE:
            raise WindowsProcessSpikeError("Process remained active after the wait completed.")
        completed = True

        return ProcessLaunchSpikeResult(
            process_id=process_id,
            exit_code=exit_code,
            timed_out=timed_out,
            executable_path=str(pinned.path),
            executable_sha256=pinned.sha256,
            executable_file_id=pinned.identity,
        )
    finally:
        if process and not completed:
            if assigned and job:
                kernel32.TerminateJobObject(job, 0xDEAD)
            else:
                kernel32.TerminateProcess(ctypes.c_void_p(process), 0xDEAD)
            kernel32.WaitForSingleObject(ctypes.c_void_p(process), INFINITE)
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE terminates any surviving descendants.
        if job:
            kernel32.CloseHandle(job)
        if thread:
            kernel32.CloseHandle(ctypes.c_void_p(thread))
        if process:
            kernel32.CloseHandle(ctypes.c_void_p(process))
        pinned.close()
