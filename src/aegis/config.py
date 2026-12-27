"""Load and validate AEGIS settings from a YAML file."""

from enum import StrEnum
from ipaddress import ip_network
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyNetwork,
    ValidationError,
    field_validator,
    model_validator,
)

LOOPBACK = ("127.0.0.0/8", "::1/128")


class ConfigError(Exception):
    """The settings file is missing, unreadable or invalid."""


class Mode(StrEnum):
    """How far AEGIS may go when it sees a threat."""

    DETECT_ONLY = "detect_only"
    DRY_RUN = "dry_run"
    ENFORCE = "enforce"


class Settings(BaseModel):
    """Validated settings. The defaults are the safest choices."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: Mode = Mode.DETECT_ONLY
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    enforcement_enabled: bool = Field(default=False, strict=True)
    block_seconds: int = Field(default=600, gt=0, strict=True)
    max_block_seconds: int = Field(default=86_400, gt=0, le=604_800, strict=True)
    allowlist: tuple[IPvAnyNetwork, ...] = Field(default=(), validate_default=True)

    @field_validator("allowlist", mode="before")
    @classmethod
    def _require_text(cls, value: object) -> object:
        is_list = isinstance(value, (list, tuple))
        if is_list and not all(isinstance(item, str) for item in value):
            raise ValueError("every address must be written as text")
        return value

    @field_validator("allowlist")
    @classmethod
    def _always_trust_loopback(cls, value: tuple) -> tuple:
        required = tuple(ip_network(item) for item in LOOPBACK)
        return value + tuple(net for net in required if net not in value)

    @model_validator(mode="after")
    def _check_safety(self) -> Self:
        if self.mode is Mode.ENFORCE and not self.enforcement_enabled:
            raise ValueError("mode 'enforce' also needs enforcement_enabled: true")
        if self.block_seconds > self.max_block_seconds:
            raise ValueError("block_seconds cannot exceed max_block_seconds")
        return self


def load_settings(path: Path | None = None) -> Settings:
    """Return settings from `path`, or the safe defaults if no path is given."""
    if path is None:
        return Settings()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return Settings.model_validate({} if data is None else data)
    except (OSError, UnicodeError, yaml.YAMLError, ValidationError) as error:
        raise ConfigError(f"Cannot load settings from {path}: {error}") from error
