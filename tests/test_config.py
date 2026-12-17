from pathlib import Path

import pytest

from devbridge.config import ConfigurationError, Settings, WorkspaceSetting, load_settings


def test_defaults_without_config_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEVBRIDGE_CONFIG", raising=False)
    assert load_settings() == Settings()


def test_loads_valid_toml(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[app]\nname = "Local DevBridge"\nlog_level = "debug"\n', encoding="utf-8")
    assert load_settings(config) == Settings(app_name="Local DevBridge", log_level="DEBUG")


def test_loads_workspace_tables(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[workspaces.project]\nroot = "/tmp/project"\nenabled = true\n',
        encoding="utf-8",
    )
    assert load_settings(config).workspaces == (
        WorkspaceSetting("project", "/tmp/project", True),
    )


def test_rejects_unknown_keys(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[app]\nunknown = true\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match="unsupported keys"):
        load_settings(config)


def test_rejects_invalid_log_level(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[app]\nlog_level = "TRACE"\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match="logging level"):
        load_settings(config)


def test_rejects_invalid_workspace_entry(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('[workspaces.project]\nenabled = "yes"\n', encoding="utf-8")
    with pytest.raises(ConfigurationError, match="requires a non-empty root"):
        load_settings(config)


def test_rejects_oversized_config(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_bytes(b"#" * (64 * 1024 + 1))
    with pytest.raises(ConfigurationError, match="64 KiB"):
        load_settings(config)


def test_workspace_operations_default_to_read_only(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[workspaces.project]\nroot = "/tmp/project"\nenabled = true\n',
        encoding="utf-8",
    )
    assert load_settings(config).workspaces[0].operations == ("directory.list", "file.read")


def test_workspace_can_explicitly_opt_in_to_file_creation(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[workspaces.project]\nroot = "/tmp/project"\n'
        'operations = ["directory.list", "file.read", "file.create"]\n',
        encoding="utf-8",
    )
    assert load_settings(config).workspaces[0].operations == (
        "directory.list",
        "file.read",
        "file.create",
    )


@pytest.mark.parametrize(
    "operations",
    [
        '[]',
        '["file.delete"]',
        '["file.replace"]',
        '["file.move"]',
        '["file.create", "file.create"]',
        '"file.create"',
    ],
)
def test_rejects_empty_duplicate_or_unsupported_workspace_operations(
    tmp_path: Path,
    operations: str,
) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[workspaces.project]\nroot = "/tmp/project"\n'
        f"operations = {operations}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="operations|file.replace"):
        load_settings(config)


def test_workspace_must_opt_in_to_replace_and_recovery_together(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[workspaces.project]\nroot = "/tmp/project"\n'
        'operations = ["directory.list", "file.read", "file.replace", "file.recover"]\n',
        encoding="utf-8",
    )
    assert load_settings(config).workspaces[0].operations == (
        "directory.list",
        "file.read",
        "file.replace",
        "file.recover",
    )


@pytest.mark.parametrize("operation", ["file.replace", "file.recover"])
def test_workspace_cannot_enable_replace_without_recovery_or_recovery_without_replace(
    tmp_path: Path,
    operation: str,
) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[workspaces.project]\nroot = "/tmp/project"\n'
        f'operations = ["directory.list", "file.read", "{operation}"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="file.replace and file.recover together"):
        load_settings(config)


def test_loads_operator_defined_process_tool_with_bounded_limits(tmp_path: Path) -> None:
    from devbridge.config import ProcessToolSetting

    config = tmp_path / "config.toml"
    config.write_text(
        "[process_tools.pytest]\n"
        "executable = 'C:\\Python312\\python.exe'\n"
        "description = 'Run approved test invocations'\n"
        "timeout_seconds = 20\n"
        "max_output_bytes = 131072\n",
        encoding="utf-8",
    )
    assert load_settings(config).process_tools == (
        ProcessToolSetting(
            "pytest",
            "C:\\Python312\\python.exe",
            "Run approved test invocations",
            20.0,
            131072,
        ),
    )


@pytest.mark.parametrize(
    "executable",
    [
        "'python.exe'",
        "'C:python.exe'",
        "'\\\\server\\share\\python.exe'",
        "'\\\\?\\C:\\python.exe'",
        "'C:\\tools\\..\\python.exe'",
        "'C:\\tools\\.\\python.exe'",
        "'C:\\tools\\python.exe.'",
        "'C:\\tools\\python.exe:stream'",
        "'C:\\CON'",
        "'C:\\\\tools\\python.exe'",
        "'C:/tools/python.exe'",
    ],
)
def test_rejects_nonlocal_or_ambiguous_process_executable_paths(tmp_path: Path, executable: str) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[process_tools.pytest]\n"
        f"executable = {executable}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="absolute local Windows path"):
        load_settings(config)


def test_rejects_invalid_process_tool_id(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[process_tools.'Bad Tool']\nexecutable = 'C:\\Python312\\python.exe'\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="valid lower-case ID"):
        load_settings(config)


@pytest.mark.parametrize("timeout", ["true", "0", "31", '"5"'])
def test_rejects_invalid_process_tool_timeouts(tmp_path: Path, timeout: str) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[process_tools.pytest]\n"
        "executable = 'C:\\Python312\\python.exe'\n"
        f"timeout_seconds = {timeout}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="timeout_seconds"):
        load_settings(config)


@pytest.mark.parametrize("limit", ["true", "0", "1048577", '"1024"'])
def test_rejects_invalid_process_tool_output_limits(tmp_path: Path, limit: str) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[process_tools.pytest]\n"
        "executable = 'C:\\Python312\\python.exe'\n"
        f"max_output_bytes = {limit}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="max_output_bytes"):
        load_settings(config)


def test_process_execute_workspace_grant_requires_a_configured_tool(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[workspaces.project]\n"
        "root = 'C:\\workspace'\n"
        "operations = ['directory.list', 'file.read', 'process.execute']\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="without at least one configured process tool"):
        load_settings(config)


def test_process_execute_workspace_grant_is_accepted_with_configured_tool(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[workspaces.project]\n"
        "root = 'C:\\workspace'\n"
        "operations = ['directory.list', 'file.read', 'process.execute']\n"
        "[process_tools.pytest]\n"
        "executable = 'C:\\Python312\\python.exe'\n",
        encoding="utf-8",
    )
    settings = load_settings(config)
    assert "process.execute" in settings.workspaces[0].operations
    assert settings.process_tools[0].name == "pytest"


def test_rejects_bidirectional_format_character_in_process_executable_path(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[process_tools.pytest]\n"
        "executable = 'C:\\tools\\bad\u202e.exe'\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="valid absolute executable path"):
        load_settings(config)


def test_rejects_control_characters_in_process_tool_description(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        "[process_tools.pytest]\n"
        "executable = 'C:\\Python312\\python.exe'\n"
        "description = 'bad\u202e description'\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="description"):
        load_settings(config)


@pytest.mark.parametrize("separator", ["\u2028", "\u2029"])
@pytest.mark.parametrize("field", ["executable", "description"])
def test_rejects_unicode_line_separators_in_process_tool_configuration(
    tmp_path: Path,
    separator: str,
    field: str,
) -> None:
    config = tmp_path / "config.toml"
    executable = f"C:\\Python312\\python{separator}.exe" if field == "executable" else "C:\\Python312\\python.exe"
    description = f"Run{separator}tests" if field == "description" else "Run tests"
    config.write_text(
        "[process_tools.pytest]\\n"
        f"executable = '{executable}'\\n"
        f"description = '{description}'\\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_settings(config)
