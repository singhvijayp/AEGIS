"""Load detection rules from a YAML file."""

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis.events import EventType, Severity


class RulesError(Exception):
    """The rules file is missing or invalid."""


class Rule(BaseModel):
    """Raise an incident after `threshold` events within `window_seconds`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    event_type: EventType
    threshold: int = Field(ge=2, le=1000, strict=True)
    window_seconds: int = Field(ge=1, le=86_400, strict=True)
    severity: Severity


class RuleFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: list[Rule] = Field(min_length=1)


def load_rules(path: Path) -> list[Rule]:
    """Return the rules in `path`, or raise RulesError."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        rules = RuleFile.model_validate(data).rules
    except (OSError, UnicodeError, yaml.YAMLError, ValidationError) as error:
        raise RulesError(f"Cannot load rules from {path}: {error}") from error
    if len({rule.id for rule in rules}) != len(rules):
        raise RulesError(f"Rule ids must be unique in {path}")
    return rules
