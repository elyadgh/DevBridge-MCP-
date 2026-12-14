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
