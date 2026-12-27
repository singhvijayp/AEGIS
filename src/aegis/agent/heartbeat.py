"""Tell the server the agent is alive."""

import logging
import threading

from aegis.agent.client import ServerError, heartbeat_payload, post_json

log = logging.getLogger("aegis.agent")


def send_heartbeat(server: str, agent_id: str, token: str) -> None:
    """Send one heartbeat, or raise ServerError."""
    post_json(server, "/heartbeat", heartbeat_payload(agent_id), token)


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
        except ServerError as error:
            log.warning("heartbeat failed", extra={"details": {"why": str(error)}})
        stop.wait(seconds)
