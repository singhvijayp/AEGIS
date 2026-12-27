"""Tests for the server."""

from fastapi.testclient import TestClient

from aegis.server.app import create_app
from aegis.server.tokens import agent_token


def test_health() -> None:
    response = TestClient(create_app()).get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "0.1.0"}


def test_nothing_else_is_exposed() -> None:
    assert TestClient(create_app()).get("/events").status_code == 404


SECRET = "s" * 32


def post(token: str, secret: str = SECRET) -> int:
    client = TestClient(create_app(secret))
    headers = {"Authorization": f"Bearer {token}"}
    body = {"agent_id": "vm-1"}
    return client.post("/heartbeat", json=body, headers=headers).status_code


def test_heartbeat_with_right_token() -> None:
    assert post(agent_token(SECRET, "vm-1")) == 200


def test_heartbeat_with_wrong_token() -> None:
    assert post(agent_token(SECRET, "vm-2")) == 401


def test_heartbeat_without_server_secret() -> None:
    assert post("anything", secret="") == 503
