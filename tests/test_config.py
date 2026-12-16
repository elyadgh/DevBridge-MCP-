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
