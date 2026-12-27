"""Tests for settings loading and safety checks."""

from ipaddress import ip_network
from pathlib import Path

import pytest

from aegis.config import ConfigError, Mode, load_settings

EXAMPLE = Path(__file__).parent.parent / "config.example.yaml"


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_are_safe() -> None:
    settings = load_settings()
    assert settings.mode is Mode.DETECT_ONLY
    assert settings.enforcement_enabled is False
    assert ip_network("127.0.0.0/8") in settings.allowlist


def test_example_file_matches_defaults() -> None:
    assert load_settings(EXAMPLE) == load_settings()


def test_loopback_stays_trusted(tmp_path: Path) -> None:
    settings = load_settings(write(tmp_path, "allowlist: [192.168.56.1]"))
    assert ip_network("192.168.56.1/32") in settings.allowlist
    assert ip_network("::1/128") in settings.allowlist


def test_enforce_with_both_switches(tmp_path: Path) -> None:
    text = "mode: enforce\nenforcement_enabled: true"
    assert load_settings(write(tmp_path, text)).mode is Mode.ENFORCE


@pytest.mark.parametrize(
    "text",
    [
        "mode: enforce",
        "mode: attack",
        "log_level: LOUD",
        "block_seconds: 0",
        "block_seconds: 90000",
        "max_block_seconds: 9999999",
        "enforcement_enabled: 'yes'",
        "allowlist: [not-an-address]",
        "allowlist: [5]",
        "blok_seconds: 60",
        "- just\n- a list",
        "mode: [unclosed",
    ],
)
def test_bad_values_are_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigError):
        load_settings(write(tmp_path, text))


def test_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(tmp_path / "missing.yaml")
