from __future__ import annotations

import pytest

from devbridge.config import ProcessToolSetting
from devbridge.errors import DomainError
from devbridge.process_tools import ProcessToolRegistry


def test_registry_returns_only_operator_defined_tools():
    tool = ProcessToolSetting(
        "pytest",
        "C:\\Python312\\python.exe",
        "Run approved test invocations",
        20.0,
        131072,
    )
    registry = ProcessToolRegistry((tool,))

    assert registry.get("pytest") is tool
    assert registry.list_tools() == (tool,)
    with pytest.raises(DomainError):
        registry.get("powershell")


def test_registry_version_changes_when_any_execution_setting_changes():
    original = ProcessToolSetting(
        "pytest",
        "C:\\Python312\\python.exe",
        "Run tests",
        20.0,
        131072,
    )
    changed_timeout = ProcessToolSetting(
        "pytest",
        "C:\\Python312\\python.exe",
        "Run tests",
        10.0,
        131072,
    )
    changed_executable = ProcessToolSetting(
        "pytest",
        "C:\\Python312\\pythonw.exe",
        "Run tests",
        20.0,
        131072,
    )

    assert ProcessToolRegistry((original,)).version != ProcessToolRegistry((changed_timeout,)).version
    assert ProcessToolRegistry((original,)).version != ProcessToolRegistry((changed_executable,)).version


def test_registry_rejects_duplicate_ids():
    tool = ProcessToolSetting("pytest", "C:\\Python312\\python.exe", "Run tests")
    with pytest.raises(ValueError, match="unique"):
        ProcessToolRegistry((tool, tool))


def test_registry_rejects_non_tuple_input():
    with pytest.raises(TypeError, match="tuple"):
        ProcessToolRegistry([])


@pytest.mark.parametrize(
    "tool",
    [
        ProcessToolSetting("Bad Tool", "C:\\tools\\python.exe", "Run tests"),
        ProcessToolSetting("python", "python.exe", "Run tests"),
        ProcessToolSetting("python", "C:\\tools\\python.exe:stream", "Run tests"),
        ProcessToolSetting("python", "C:\\tools\\python.exe", "Run tests", True, 1024),
        ProcessToolSetting("python", "C:\\tools\\python.exe", "Run tests", 5.0, True),
    ],
)
def test_registry_rejects_invalid_direct_tool_settings(tool):
    with pytest.raises(ValueError):
        ProcessToolRegistry((tool,))


def test_registry_rejects_more_than_supported_tool_count():
    tools = tuple(
        ProcessToolSetting(f"tool-{index}", f"C:\\tools\\tool{index}.exe", "Run tool")
        for index in range(33)
    )
    with pytest.raises(ValueError, match="At most 32"):
        ProcessToolRegistry(tools)


@pytest.mark.parametrize("separator", ["\u2028", "\u2029"])
def test_registry_rejects_unicode_line_separators_in_tool_path_and_description(separator):
    invalid_path = ProcessToolSetting(
        "pytest",
        f"C:\\tools\\bad{separator}.exe",
        "Run tests",
    )
    with pytest.raises(ValueError, match="executable path"):
        ProcessToolRegistry((invalid_path,))

    invalid_description = ProcessToolSetting(
        "pytest",
        "C:\\tools\\python.exe",
        f"Run{separator}tests",
    )
    with pytest.raises(ValueError, match="description"):
        ProcessToolRegistry((invalid_description,))
