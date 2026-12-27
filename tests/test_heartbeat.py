"""Tests for sending heartbeats, using a small stand-in server."""

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest

from aegis.agent.client import ServerError, check_server_url
from aegis.agent.heartbeat import send_heartbeat


class Handler(BaseHTTPRequestHandler):
    status = 200
    seen: ClassVar[list[tuple[str, str | None, dict]]] = []

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.seen.append(
            (self.path, self.headers["Authorization"], json.loads(body))
        )
        self.send_response(self.status)
        self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def url() -> Iterator[str]:
    Handler.status = 200
    Handler.seen.clear()
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_sends_id_and_token(url: str) -> None:
    send_heartbeat(url, "vm-1", "abc")
    assert Handler.seen == [("/heartbeat", "Bearer abc", {"agent_id": "vm-1"})]


@pytest.mark.parametrize("status", [307, 401, 500])
def test_refusal_and_redirect_are_errors(url: str, status: int) -> None:
    Handler.status = status
    with pytest.raises(ServerError):
        send_heartbeat(url, "vm-1", "abc")
    assert len(Handler.seen) == 1


def test_error_text_hides_the_token(url: str) -> None:
    with pytest.raises(ServerError) as caught:
        send_heartbeat(url, "vm-1", "private\nvalue")
    assert "private" not in str(caught.value)


@pytest.mark.parametrize(
    "bad", ["http://192.0.2.1:8000", "ftp://localhost", "127.0.0.1:8000"]
)
def test_unsafe_addresses_are_refused(bad: str) -> None:
    with pytest.raises(ValueError):
        check_server_url(bad)
