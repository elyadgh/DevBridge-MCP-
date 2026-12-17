from __future__ import annotations

import sys

import pytest

from devbridge.windows_process_stdio_spike import (
    run_bounded_output_process_spike,
)

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The bounded Windows process I/O spike requires Windows.",
)


def test_captures_stdout_and_stderr_separately_and_preserves_exit_code():
    result = run_bounded_output_process_spike(
        sys.executable,
        (
            "-c",
            "import sys; sys.stdout.write('out'); sys.stderr.write('err'); raise SystemExit(7)",
        ),
        timeout_seconds=5,
    )

    assert result.stdout == b"out"
    assert result.stderr == b"err"
    assert result.exit_code == 7
    assert result.timed_out is False
    assert result.output_limit_exceeded is False


def test_child_stdin_is_closed_and_reads_eof():
    result = run_bounded_output_process_spike(
        sys.executable,
        ("-c", "import sys; print('EOF' if sys.stdin.read() == '' else 'NOT_EOF')"),
        timeout_seconds=5,
    )

    assert b"EOF" in result.stdout
    assert b"NOT_EOF" not in result.stdout
    assert result.exit_code == 0


def test_combined_output_limit_terminates_the_job_and_bounds_returned_bytes():
    result = run_bounded_output_process_spike(
        sys.executable,
        (
            "-c",
            "import sys, time; sys.stdout.write('x' * 600); sys.stdout.flush(); "
            "sys.stderr.write('y' * 600); sys.stderr.flush(); time.sleep(30)",
        ),
        timeout_seconds=8,
        max_output_bytes=1024,
    )

    assert result.output_limit_exceeded is True
    assert result.timed_out is False
    assert len(result.stdout) + len(result.stderr) <= 1024
    assert result.exit_code != 0


def test_timeout_terminates_job_and_keeps_output_captured_before_timeout():
    result = run_bounded_output_process_spike(
        sys.executable,
        (
            "-c",
            "import sys, time; print('started', flush=True); time.sleep(30)",
        ),
        timeout_seconds=0.25,
        max_output_bytes=1024,
    )

    assert result.timed_out is True
    assert b"started" in result.stdout
    assert result.exit_code != 0


@pytest.mark.parametrize("limit", [0, -1, 1024 * 1024 + 1, True])
def test_rejects_invalid_output_limits(limit):
    with pytest.raises(ValueError, match="max_output_bytes"):
        run_bounded_output_process_spike(
            sys.executable,
            (),
            max_output_bytes=limit,
        )


def test_rejects_invalid_argument_before_process_creation():
    with pytest.raises(ValueError, match="NUL-free"):
        run_bounded_output_process_spike(
            sys.executable,
            ("bad\x00arg",),
        )


def test_uses_workspace_pinned_working_directory_and_returns_its_identity(tmp_path):
    from devbridge.windows_process_cwd_spike import WindowsWorkingDirectoryPin

    workspace = tmp_path / "workspace"
    nested = workspace / "build" / "output"
    nested.mkdir(parents=True)
    with WindowsWorkingDirectoryPin.open(workspace, "build\\output") as pin:
        expected_identity = pin.identity_chain

    result = run_bounded_output_process_spike(
        sys.executable,
        ("-c", "import os; print(os.getcwd())"),
        timeout_seconds=5,
        workspace_root=str(workspace),
        working_directory_relative_path="build\\output",
        expected_working_directory_identity=expected_identity,
    )

    assert result.exit_code == 0
    assert result.stdout.decode("utf-8").strip().casefold() == str(nested).casefold()
    assert result.working_directory.casefold() == str(nested).casefold()
    assert result.working_directory_identity == expected_identity


def test_rejects_changed_working_directory_identity_before_process_creation(tmp_path):
    from devbridge.windows_process_cwd_spike import WindowsWorkingDirectoryPin

    workspace = tmp_path / "workspace"
    target = workspace / "work"
    old_target = workspace / "work-old"
    target.mkdir(parents=True)
    with WindowsWorkingDirectoryPin.open(workspace, "work") as pin:
        expected_identity = pin.identity_chain

    target.rename(old_target)
    target.mkdir()

    from devbridge.windows_native_api import WindowsNativeFilesystemError

    with pytest.raises(WindowsNativeFilesystemError, match="identity chain changed"):
        run_bounded_output_process_spike(
            sys.executable,
            ("-c", "raise SystemExit(99)"),
            timeout_seconds=5,
            workspace_root=str(workspace),
            working_directory_relative_path="work",
            expected_working_directory_identity=expected_identity,
        )


@pytest.mark.parametrize("relative_path", ["..", ".", "\\\\outside", "C:\\\\outside", "sub/../outside"])
def test_rejects_invalid_workspace_working_directory_before_process_creation(tmp_path, relative_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with pytest.raises(ValueError):
        run_bounded_output_process_spike(
            sys.executable,
            (),
            workspace_root=str(workspace),
            working_directory_relative_path=relative_path,
            expected_working_directory_identity=("placeholder",),
        )


def test_working_directory_handle_chain_stays_pinned_until_process_tree_finishes(tmp_path):
    import threading
    import time

    from devbridge.windows_process_cwd_spike import WindowsWorkingDirectoryPin

    workspace = tmp_path / "workspace"
    working = workspace / "work"
    workspace.mkdir()
    working.mkdir()
    started = tmp_path / "child-started"
    release = tmp_path / "child-release"

    with WindowsWorkingDirectoryPin.open(workspace, "work") as pin:
        expected_identity = pin.identity_chain

    outcome = {}

    def run_child():
        try:
            outcome["result"] = run_bounded_output_process_spike(
                sys.executable,
                (
                    "-c",
                    "import pathlib, sys, time; "
                    "pathlib.Path(sys.argv[1]).write_text('ready'); "
                    "release = pathlib.Path(sys.argv[2]); "
                    "exec('while not release.exists(): time.sleep(0.02)')",
                    str(started),
                    str(release),
                ),
                timeout_seconds=8,
                workspace_root=str(workspace),
                working_directory_relative_path="work",
                expected_working_directory_identity=expected_identity,
            )
        except BaseException as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=run_child, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while not started.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert started.exists(), "child process did not start"

    with pytest.raises(OSError):
        working.rename(workspace / "work-renamed")

    release.write_text("continue", encoding="ascii")
    thread.join(timeout=10)
    assert not thread.is_alive(), "process runner did not finish"
    assert "error" not in outcome, repr(outcome.get("error"))
    assert outcome["result"].exit_code == 0
    assert outcome["result"].working_directory_identity == expected_identity


@pytest.mark.parametrize("timeout", [0, 0.01, 30.01, True, float("nan"), float("inf")])
def test_rejects_invalid_timeout_before_opening_process_resources(timeout):
    with pytest.raises(ValueError, match="timeout_seconds"):
        run_bounded_output_process_spike(
            sys.executable,
            (),
            timeout_seconds=timeout,
        )


def test_rejects_executable_hash_changed_after_prepare_before_process_creation():
    from devbridge.windows_process_launch_spike import _PinnedExecutable
    from devbridge.windows_process_stdio_spike import WindowsProcessSpikeError

    pinned = _PinnedExecutable.open(sys.executable)
    expected_identity = pinned.identity
    pinned.close()

    with pytest.raises(WindowsProcessSpikeError, match="changed after the approved prepare step"):
        run_bounded_output_process_spike(
            sys.executable,
            (),
            expected_executable_identity=expected_identity,
            expected_executable_sha256="0" * 64,
        )


def test_rejects_malformed_expected_executable_identity_before_opening_process():
    with pytest.raises(ValueError, match="expected_executable_identity"):
        run_bounded_output_process_spike(
            sys.executable,
            (),
            expected_executable_identity="not-an-identity",
            expected_executable_sha256="0" * 64,
        )


def test_requires_executable_identity_and_hash_as_a_pair():
    with pytest.raises(ValueError, match="supplied together"):
        run_bounded_output_process_spike(
            sys.executable,
            (),
            expected_executable_identity="0000000000000000:00000000000000000000000000000000",
        )


def test_rejects_changed_absolute_working_directory_path_before_process_creation(tmp_path):
    from devbridge.windows_process_cwd_spike import WindowsWorkingDirectoryPin
    from devbridge.windows_process_stdio_spike import WindowsProcessSpikeError

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with WindowsWorkingDirectoryPin.open(workspace) as pin:
        expected_identity = pin.identity_chain

    with pytest.raises(WindowsProcessSpikeError, match="absolute path changed"):
        run_bounded_output_process_spike(
            sys.executable,
            (),
            workspace_root=str(workspace),
            expected_working_directory_identity=expected_identity,
            expected_working_directory_absolute_path=str(workspace / "changed"),
        )
