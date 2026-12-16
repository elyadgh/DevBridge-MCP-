from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from devbridge.windows_process_launch_spike import (
    run_suspended_process_job_spike,
)

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The suspended process and Job Object spike requires Windows.",
)


def test_launches_exact_image_suspended_verifies_and_returns_exit_code():
    result = run_suspended_process_job_spike(
        sys.executable,
        ("-c", "raise SystemExit(23)"),
        timeout_seconds=5,
    )

    assert result.exit_code == 23
    assert result.timed_out is False
    assert result.process_id > 0
    assert result.executable_sha256
    assert result.executable_file_id


def test_timeout_terminates_the_assigned_job():
    result = run_suspended_process_job_spike(
        sys.executable,
        ("-c", "import time; time.sleep(30)"),
        timeout_seconds=0.25,
    )

    assert result.timed_out is True
    assert result.exit_code != 0


def test_closing_job_kills_child_processes_after_root_exits(tmp_path):
    child_pid_file = tmp_path / "child.pid"
    child_script = tmp_path / "child.py"
    child_script.write_text(
        "import os, time\n"
        f"open({str(child_pid_file)!r}, 'w', encoding='ascii').write(str(os.getpid()))\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    parent_script = tmp_path / "parent.py"
    parent_script.write_text(
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, {str(child_script)!r}])\n"
        f"pid_file = {str(child_pid_file)!r}\n"
        "for _ in range(300):\n"
        "    if os.path.exists(pid_file): break\n"
        "    time.sleep(0.01)\n"
        "if not os.path.exists(pid_file): raise SystemExit(91)\n",
        encoding="utf-8",
    )
    # The parent script needs os to poll for the child PID file.
    parent_script.write_text(
        parent_script.read_text(encoding="utf-8").replace(
            "import subprocess, sys, time",
            "import os, subprocess, sys, time",
        ),
        encoding="utf-8",
    )

    result = run_suspended_process_job_spike(
        sys.executable,
        (str(parent_script),),
        timeout_seconds=8,
    )
    assert result.exit_code == 0
    assert child_pid_file.exists()
    child_pid = int(child_pid_file.read_text(encoding="ascii"))

    kernel32 = __import__("ctypes").WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [
        __import__("ctypes").c_ulong,
        __import__("ctypes").c_int,
        __import__("ctypes").c_ulong,
    ]
    kernel32.OpenProcess.restype = __import__("ctypes").c_void_p
    kernel32.WaitForSingleObject.argtypes = [
        __import__("ctypes").c_void_p,
        __import__("ctypes").c_ulong,
    ]
    kernel32.WaitForSingleObject.restype = __import__("ctypes").c_ulong
    kernel32.CloseHandle.argtypes = [__import__("ctypes").c_void_p]
    kernel32.CloseHandle.restype = __import__("ctypes").c_int
    process = kernel32.OpenProcess(0x00100000, False, child_pid)
    if process:
        try:
            assert kernel32.WaitForSingleObject(process, 2000) == 0
        finally:
            kernel32.CloseHandle(process)
    else:
        assert __import__("ctypes").get_last_error() == 87


def test_rejects_non_absolute_executable_before_launch(tmp_path):
    with pytest.raises(ValueError, match="absolute"):
        run_suspended_process_job_spike("python.exe", ())


def test_rejects_invalid_arguments_before_launch():
    with pytest.raises(ValueError, match="NUL-free"):
        run_suspended_process_job_spike(sys.executable, ("bad\x00arg",))


def test_non_windows_guard_is_explicit():
    if sys.platform == "win32":
        pytest.skip("This test validates the non-Windows guard.")
    with pytest.raises(OSError, match="only on Windows"):
        run_suspended_process_job_spike(sys.executable, ())
