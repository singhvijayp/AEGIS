"""Tests for detection rules and the engine."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegis.detection.engine import DetectionEngine, Incident
from aegis.detection.rules import RulesError, load_rules
from aegis.events import SecurityEvent, Severity

RULES = Path(__file__).parent.parent / "rules.yaml"
START = datetime(2026, 12, 28, tzinfo=UTC)


def make(second: int, ip: str = "192.0.2.1", ok: bool = False) -> SecurityEvent:
    return SecurityEvent(
        event_type="ssh_auth_success" if ok else "ssh_auth_failure",
        occurred_at=START + timedelta(seconds=second),
        agent_id="vm-1",
        source_ip=ip,
        username="root",
    )


def run(events: list[SecurityEvent]) -> list[Incident]:
    engine = DetectionEngine(load_rules(RULES))
    return [found for event in events for found in engine.process(event)]


def test_five_failures_make_one_incident() -> None:
    found = run([make(i) for i in range(20)])
    assert len(found) == 1
    assert found[0].severity is Severity.HIGH
    assert len(found[0].event_ids) == 5


def test_four_failures_are_not_enough() -> None:
    assert run([make(i) for i in range(4)]) == []


def test_slow_failures_are_ignored() -> None:
    assert run([make(i * 20) for i in range(10)]) == []


def test_addresses_are_counted_separately() -> None:
    assert run([make(i, f"192.0.2.{i % 2}") for i in range(8)]) == []


def test_new_attack_after_quiet_is_reported() -> None:
    events = [make(i) for i in range(5)] + [make(200 + i) for i in range(5)]
    assert len(run(events)) == 2


def test_success_after_guessing_is_critical() -> None:
    found = run([make(i) for i in range(5)] + [make(6, ok=True)])
    assert [f.severity for f in found] == [Severity.HIGH, Severity.CRITICAL]


def test_normal_login_is_quiet() -> None:
    assert run([make(0), make(1, ok=True)]) == []


@pytest.mark.parametrize("text", ["", "rules: []", "rules: [{id: x}]", "rules: ["])
def test_bad_rules_are_rejected(tmp_path: Path, text: str) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(RulesError):
        load_rules(path)
