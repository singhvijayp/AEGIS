"""Tests for the server."""

from fastapi.testclient import TestClient

from aegis.server.app import create_app


def test_health() -> None:
    response = TestClient(create_app()).get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "0.1.0"}


def test_nothing_else_is_exposed() -> None:
    assert TestClient(create_app()).get("/events").status_code == 404
