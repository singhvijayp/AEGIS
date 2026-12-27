"""Tests for saving events."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from aegis.events import SecurityEvent
from aegis.storage import EventStore


def make(time: str, username: str = "root") -> SecurityEvent:
    return SecurityEvent(
        event_type="ssh_auth_failure",
        occurred_at=time,
        agent_id="lab-vm-1",
        username=username,
    )


@pytest.fixture
def store(tmp_path: Path) -> Iterator[EventStore]:
    with EventStore(tmp_path / "test.db") as opened:
        yield opened


def test_newest_first(store: EventStore) -> None:
    old = make("2026-12-28T01:00:00Z")
    new = make("2026-12-28T01:00:00.5Z")
    store.add(new)
    store.add(old)
    assert store.recent() == [new, old]
    assert store.recent(1) == [new]


def test_duplicate_is_ignored(store: EventStore) -> None:
    event = make("2026-12-28T01:00:00Z")
    assert store.add(event) is True
    assert store.add(event) is False
    assert store.recent() == [event]


def test_hostile_text_is_stored_as_text(store: EventStore) -> None:
    event = make("2026-12-28T01:00:00Z", "x'); DROP TABLE events;--")
    store.add(event)
    assert store.recent() == [event]


def test_data_survives_reopening(tmp_path: Path) -> None:
    event = make("2026-12-28T01:00:00Z")
    with EventStore(tmp_path / "test.db") as first:
        first.add(event)
    with EventStore(tmp_path / "test.db") as second:
        assert second.recent() == [event]


@pytest.mark.parametrize("limit", [0, -1])
def test_bad_limit(store: EventStore, limit: int) -> None:
    with pytest.raises(ValueError):
        store.recent(limit)
