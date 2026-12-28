"""Tests for the server."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis.server.app import create_app
from aegis.server.tokens import agent_token

SECRET = "s" * 32
EVENT = {
    "event_id": "54edffb8-adb0-4ae1-922d-44f8a97bcd33",
    "event_type": "ssh_auth_failure",
    "occurred_at": "2026-12-28T00:00:00Z",
    "agent_id": "vm-1",
}


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(SECRET, tmp_path / "test.db"))


def auth(agent_id: str = "vm-1") -> dict[str, str]:
    return {"Authorization": f"Bearer {agent_token(SECRET, agent_id)}"}


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "0.1.0"}


@pytest.mark.parametrize("path", ["/events", "/incidents", "/actions", "/agents"])
def test_only_admin_can_read(tmp_path: Path, path: str) -> None:
    admin = "a" * 32
    client = TestClient(create_app(SECRET, tmp_path / "test.db", admin))
    good = {"Authorization": f"Bearer {admin}"}
    assert client.get(path, headers=good).status_code == 200
    assert client.get(path).status_code == 401
    assert client.get(path, headers=auth()).status_code == 401


def test_stored_records_can_be_read(tmp_path: Path) -> None:
    admin = "a" * 32
    client = TestClient(create_app(SECRET, tmp_path / "test.db", admin))
    good = {"Authorization": f"Bearer {admin}"}
    action = {
        "agent_id": "vm-1",
        "incident_id": EVENT["event_id"],
        "outcome": "blocked",
        "ip": "192.0.2.1",
        "seconds": 600,
    }
    assert client.post("/actions", json=action, headers=auth()).status_code == 200
    client.post("/events", json=EVENT, headers=auth())
    client.post("/heartbeat", json={"agent_id": "vm-1"}, headers=auth())
    assert client.get("/actions", headers=good).json()[0]["ip"] == "192.0.2.1"
    assert client.get("/events", headers=good).json()[0]["agent_id"] == "vm-1"
    assert client.get("/agents", headers=good).json()[0]["agent_id"] == "vm-1"


def test_heartbeat(client: TestClient) -> None:
    body = {"agent_id": "vm-1"}
    assert client.post("/heartbeat", json=body, headers=auth()).status_code == 200
    wrong = auth("vm-2")
    assert client.post("/heartbeat", json=body, headers=wrong).status_code == 401


def test_event_is_stored_once(client: TestClient) -> None:
    first = client.post("/events", json=EVENT, headers=auth())
    second = client.post("/events", json=EVENT, headers=auth())
    assert first.json() == {"status": "stored"}
    assert second.json() == {"status": "duplicate"}


@pytest.mark.parametrize("headers", [{}, auth("vm-2")])
def test_event_needs_own_token(client: TestClient, headers: dict) -> None:
    assert client.post("/events", json=EVENT, headers=headers).status_code == 401


def test_no_server_secret(tmp_path: Path) -> None:
    client = TestClient(create_app("", tmp_path / "test.db"))
    assert client.post("/events", json=EVENT, headers=auth()).status_code == 503
