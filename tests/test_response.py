"""Tests for response decisions."""

from datetime import UTC, datetime, timedelta

import pytest

from aegis.config import Settings
from aegis.detection.engine import Incident
from aegis.response.engine import Action, ResponseEngine

NOW = datetime(2026, 12, 28, tzinfo=UTC)


def incident(
    ip: str = "192.0.2.1", severity: str = "high", after: int = 0
) -> Incident:
    time = NOW + timedelta(seconds=after)
    return Incident(
        rule_id="r",
        title="t",
        agent_id="vm-1",
        source_ip=ip,
        severity=severity,
        risk_score=70,
        first_seen=time,
        last_seen=time,
        usernames=[],
        event_ids=[],
    )


def dry(**changes: object) -> ResponseEngine:
    return ResponseEngine(Settings(mode="dry_run", **changes))


def test_dry_run_would_block() -> None:
    decision = dry().decide(incident())
    assert decision.action is Action.WOULD_BLOCK
    assert decision.seconds == 600


def test_detect_only_does_nothing() -> None:
    assert ResponseEngine(Settings()).decide(incident()).action is Action.NONE


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "10.0.0.5", "0.0.0.0"])
def test_protected_addresses(ip: str) -> None:
    engine = dry(allowlist=["10.0.0.0/24"])
    assert engine.decide(incident(ip)).action is Action.NONE


def test_low_severity_is_left_alone() -> None:
    assert dry().decide(incident(severity="low")).action is Action.NONE


def test_no_repeat_until_block_expires() -> None:
    engine = dry()
    engine.decide(incident())
    assert engine.decide(incident(after=10)).action is Action.NONE
    assert engine.decide(incident(after=601)).action is Action.WOULD_BLOCK


def test_enforce_blocks_and_can_retry() -> None:
    engine = ResponseEngine(Settings(mode="enforce", enforcement_enabled=True))
    assert engine.decide(incident()).action is Action.BLOCK
    engine.forget("192.0.2.1")
    assert engine.decide(incident()).action is Action.BLOCK
