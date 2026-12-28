"""Turn an incident into a decision. Nothing here touches the firewall itself."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from aegis.config import Mode, Settings
from aegis.detection.engine import Incident
from aegis.events import Severity

SERIOUS = (Severity.HIGH, Severity.CRITICAL)


class Action(StrEnum):
    NONE = "none"
    WOULD_BLOCK = "would_block"
    BLOCK = "block"


@dataclass(frozen=True)
class Decision:
    """What AEGIS would do, and why."""

    action: Action
    ip: str
    reason: str
    seconds: int = 0


class ResponseEngine:
    """Apply the safety rules to each incident."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._blocked_until: dict[str, datetime] = {}

    def decide(self, incident: Incident) -> Decision:
        address = incident.source_ip
        ip = str(address)

        def nothing(reason: str) -> Decision:
            return Decision(Action.NONE, ip, reason)

        if self._settings.mode is Mode.DETECT_ONLY:
            return nothing("mode is detect_only")
        if any(address in network for network in self._settings.allowlist):
            return nothing("address is on the allowlist")
        if address.is_unspecified or address.is_multicast:
            return nothing("address cannot be blocked")
        if incident.severity not in SERIOUS:
            return nothing("not serious enough")
        now = incident.last_seen
        if now < self._blocked_until.get(ip, now):
            return nothing("already blocked")
        seconds = self._settings.block_seconds
        self._blocked_until = {
            key: until for key, until in self._blocked_until.items() if until > now
        }
        self._blocked_until[ip] = now + timedelta(seconds=seconds)
        enforce = self._settings.mode is Mode.ENFORCE
        action = Action.BLOCK if enforce else Action.WOULD_BLOCK
        return Decision(action, ip, incident.title, seconds)

    def forget(self, ip: str) -> None:
        """Call when a block failed, so that it is tried again."""
        self._blocked_until.pop(ip, None)
