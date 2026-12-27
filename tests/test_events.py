"""Tests for the security event form."""

from ipaddress import ip_address

import pytest
from pydantic import ValidationError

from aegis.events import SecurityEvent, Severity

GOOD = {
    "event_type": "ssh_auth_failure",
    "occurred_at": "2026-12-28T01:30:00+05:30",
    "agent_id": "lab-vm-1",
    "source_ip": "192.0.2.10",
    "username": "root",
}


def make(**changes: object) -> SecurityEvent:
    return SecurityEvent.model_validate(GOOD | changes)


def test_good_event() -> None:
    event = make()
    assert event.severity is Severity.INFO
    assert event.source_ip == ip_address("192.0.2.10")
    assert event.occurred_at.isoformat() == "2026-12-27T20:00:00+00:00"


def test_each_event_gets_its_own_id() -> None:
    assert make().event_id != make().event_id


def test_disguised_ipv4_is_unwrapped() -> None:
    assert make(source_ip="::ffff:192.0.2.10").source_ip == make().source_ip


def test_survives_json_round_trip() -> None:
    event = make()
    assert SecurityEvent.model_validate_json(event.model_dump_json()) == event


@pytest.mark.parametrize(
    "changes",
    [
        {"event_type": "party"},
        {"occurred_at": "2026-12-28T01:30:00"},
        {"agent_id": ""},
        {"agent_id": "bad name"},
        {"agent_id": "lab-vm-1\n"},
        {"source_ip": "999.1.1.1"},
        {"source_ip": 5},
        {"source_ip": "fe80::1%eth0"},
        {"username": "a" * 257},
        {"severity": "extreme"},
        {"surprise": True},
    ],
)
def test_bad_events_are_rejected(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make(**changes)


@pytest.mark.parametrize("field", ["event_type", "occurred_at", "agent_id"])
def test_required_fields(field: str) -> None:
    data = {key: value for key, value in GOOD.items() if key != field}
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(data)
