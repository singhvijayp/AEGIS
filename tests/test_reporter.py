"""Tests for delivering events."""

import threading

import pytest

from aegis.agent import reporter as module
from aegis.agent.client import ServerError
from aegis.events import SecurityEvent


def make() -> SecurityEvent:
    return SecurityEvent(
        event_type="ssh_auth_failure",
        occurred_at="2026-12-28T00:00:00Z",
        agent_id="vm-1",
    )


def deliver(
    monkeypatch: pytest.MonkeyPatch, failures: list[ServerError], count: int
) -> list[str]:
    sent: list[str] = []

    def fake_post(server: str, path: str, payload: str, token: str) -> None:
        sent.append(payload)
        if failures:
            raise failures.pop(0)

    monkeypatch.setattr(module, "post_json", fake_post)
    reporter = module.Reporter("http://localhost", "token")
    for _ in range(count):
        reporter.add(make())
    stop = threading.Event()
    worker = threading.Thread(target=reporter.run, args=(stop, 0), daemon=True)
    worker.start()
    reporter.wait_until_sent()
    stop.set()
    worker.join(timeout=5)
    return sent


def test_retries_until_server_returns(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = deliver(monkeypatch, [ServerError("down"), ServerError("down")], 1)
    assert len(sent) == 3
    assert len(set(sent)) == 1


def test_refused_event_does_not_jam_queue(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = deliver(monkeypatch, [ServerError("bad", 422)], 2)
    assert len(set(sent)) == 2


def test_full_queue_does_not_block() -> None:
    reporter = module.Reporter("http://localhost", "token", size=1)
    assert reporter.add(make()) is True
    assert reporter.add(make()) is False
