"""Tell the server the agent is alive."""

import json
import logging
import threading
import urllib.request
from http.client import HTTPException
from urllib.parse import urlsplit

log = logging.getLogger("aegis.agent")

LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


class HeartbeatError(Exception):
    """The heartbeat was not accepted."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: it could carry the token somewhere else."""

    def redirect_request(self, *args: object) -> None:
        return None


# The empty ProxyHandler stops the token being sent through a proxy.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def check_server_url(url: str) -> str:
    """Allow HTTPS anywhere, and plain HTTP only to this same computer."""
    parts = urlsplit(url)
    local = parts.scheme == "http" and parts.hostname in LOCAL_HOSTS
    if not (local or (parts.scheme == "https" and parts.hostname)):
        raise ValueError("server address must use https (http only for localhost)")
    return url.rstrip("/")


def send_heartbeat(server: str, agent_id: str, token: str) -> None:
    """Send one heartbeat, or raise HeartbeatError."""
    request = urllib.request.Request(
        f"{check_server_url(server)}/heartbeat",
        data=json.dumps({"agent_id": agent_id}).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    try:
        with _opener.open(request, timeout=10):
            pass
    except (OSError, HTTPException, ValueError) as error:
        # A ValueError here can contain the token, so do not repeat its text.
        reason = "bad request" if isinstance(error, ValueError) else str(error)
        raise HeartbeatError(reason) from None


def beat_forever(
    server: str,
    agent_id: str,
    token: str,
    stop: threading.Event,
    seconds: float = 30,
) -> None:
    """Send heartbeats until `stop` is set. A failure never stops the agent."""
    while not stop.is_set():
        try:
            send_heartbeat(server, agent_id, token)
            log.info("heartbeat accepted")
        except HeartbeatError as error:
            log.warning("heartbeat failed", extra={"details": {"why": str(error)}})
        stop.wait(seconds)
