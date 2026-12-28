"""Tests for action records and how reports are routed."""

import threading
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegis.agent import reporter as module
from aegis.records import ActionRecord


def make(**changes: object) -> ActionRecord:
    data = {
        "agent_id": "vm-1",
        "incident_id": uuid4(),
        "outcome": "blocked",
        "ip": "192.0.2.1",
        "seconds": 600,
    }
    return ActionRecord.model_validate(data | changes)


@pytest.mark.parametrize(
    "changes", [{"outcome": "deleted"}, {"ip": "x"}, {"seconds": -1}]
)
def test_bad_records_are_rejected(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make(**changes)


def test_actions_go_to_their_own_address(monkeypatch: pytest.MonkeyPatch) -> None:
    paths: list[str] = []
    monkeypatch.setattr(module, "post_json", lambda s, path, p, t: paths.append(path))
    reporter = module.Reporter("http://localhost", "token")
    reporter.add(make())
    stop = threading.Event()
    worker = threading.Thread(target=reporter.run, args=(stop,), daemon=True)
    worker.start()
    reporter.wait_until_sent()
    stop.set()
    worker.join(timeout=5)
    assert paths == ["/actions"]
