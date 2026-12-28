"""Queue reports and deliver them to the server, retrying when it is away.

The queue is in memory: events not yet delivered are lost if the agent stops.
"""

import logging
import queue
import threading

from aegis.agent.client import ServerError, post_json
from aegis.detection.engine import Incident
from aegis.events import SecurityEvent
from aegis.records import ActionRecord

log = logging.getLogger("aegis.agent")

# The server will never accept these, so retrying would jam the queue.
PERMANENT = (400, 413, 422)

Report = SecurityEvent | Incident | ActionRecord
PATHS = {SecurityEvent: "/events", Incident: "/incidents", ActionRecord: "/actions"}


class Reporter:
    """Deliver events in order, without ever blocking the log reader."""

    def __init__(self, server: str, token: str, size: int = 1000) -> None:
        self._server = server
        self._token = token
        self._queue: queue.Queue[Report] = queue.Queue(size)

    def add(self, report: Report) -> bool:
        """Queue a report. Return False if the queue is full."""
        try:
            self._queue.put_nowait(report)
        except queue.Full:
            log.warning("queue full, report not sent")
            return False
        return True

    def run(self, stop: threading.Event, retry_seconds: float = 5) -> None:
        """Send queued events until `stop` is set."""
        while not stop.is_set():
            try:
                event = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            self._deliver(event, stop, retry_seconds)
            self._queue.task_done()

    def wait_until_sent(self) -> None:
        self._queue.join()

    def _deliver(
        self, event: Report, stop: threading.Event, retry_seconds: float
    ) -> None:
        while not stop.is_set():
            try:
                path = PATHS[type(event)]
                post_json(self._server, path, event.model_dump_json(), self._token)
                return
            except ServerError as error:
                details = {"why": str(error)}
                if error.status in PERMANENT:
                    log.error("event refused", extra={"details": details})
                    return
                log.warning("event not sent yet", extra={"details": details})
                stop.wait(retry_seconds)
