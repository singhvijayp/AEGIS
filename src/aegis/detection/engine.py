"""Count events per source address and raise incidents."""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress

from aegis.detection.rules import Rule
from aegis.events import EventType, SecurityEvent, Severity

SCORES = {
    Severity.INFO: 10,
    Severity.LOW: 25,
    Severity.MEDIUM: 50,
    Severity.HIGH: 70,
    Severity.CRITICAL: 95,
}
MAX_TRACKED = 10_000


class Incident(BaseModel):
    """A pattern worth acting on."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: UUID = Field(default_factory=uuid4)
    rule_id: str
    title: str
    agent_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    source_ip: IPvAnyAddress
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    usernames: list[str] = Field(max_length=1001)
    event_ids: list[UUID] = Field(max_length=1001)


@dataclass
class _Track:
    """Recent matching events from one address, for one rule."""

    events: deque[SecurityEvent]
    reported: bool = field(default=False)


class DetectionEngine:
    """Feed events in; get incidents out.

    One continuous attack gives one incident. After a quiet period as long as
    the rule's window, a new attack is reported again.
    """

    def __init__(self, rules: list[Rule]) -> None:
        self._rules = rules
        self._tracks: dict[tuple[str, str], _Track] = {}

    def process(self, event: SecurityEvent) -> list[Incident]:
        if event.source_ip is None:
            return []
        incidents = []
        for rule in self._rules:
            key = (rule.id, str(event.source_ip))
            track = self._tracks.get(key)
            if track and self._expired(track, rule, event.occurred_at):
                del self._tracks[key]
                track = None
            if event.event_type is rule.event_type:
                if track is None:
                    self._make_room()
                    track = _Track(deque(maxlen=rule.threshold))
                    self._tracks[key] = track
                track.events.append(event)
                if not track.reported and self._reached(track, rule):
                    track.reported = True
                    incidents.append(self._incident(rule, list(track.events)))
            elif (
                rule.event_type is EventType.SSH_AUTH_FAILURE
                and event.event_type is EventType.SSH_AUTH_SUCCESS
                and track
                and track.reported
            ):
                # Guessing followed by a successful login: far more serious.
                del self._tracks[key]
                incidents.append(
                    self._incident(
                        rule,
                        [*track.events, event],
                        title="Login succeeded after repeated failures",
                        severity=Severity.CRITICAL,
                    )
                )
        return incidents

    @staticmethod
    def _expired(track: _Track, rule: Rule, now: datetime) -> bool:
        window = timedelta(seconds=rule.window_seconds)
        return now - track.events[-1].occurred_at > window

    @staticmethod
    def _reached(track: _Track, rule: Rule) -> bool:
        if len(track.events) < rule.threshold:
            return False
        span = track.events[-1].occurred_at - track.events[0].occurred_at
        return span <= timedelta(seconds=rule.window_seconds)

    def _make_room(self) -> None:
        """Keep memory bounded: forget the longest-standing address."""
        if len(self._tracks) >= MAX_TRACKED:
            del self._tracks[next(iter(self._tracks))]

    @staticmethod
    def _incident(
        rule: Rule,
        events: list[SecurityEvent],
        title: str | None = None,
        severity: Severity | None = None,
    ) -> Incident:
        severity = severity or rule.severity
        names = sorted({e.username for e in events if e.username is not None})
        # Trying several different accounts is a stronger sign of an attack.
        bonus = 10 if len(names) >= 3 else 0
        return Incident(
            rule_id=rule.id,
            title=title or rule.title,
            agent_id=events[-1].agent_id,
            source_ip=events[-1].source_ip,
            severity=severity,
            risk_score=min(100, SCORES[severity] + bonus),
            first_seen=events[0].occurred_at,
            last_seen=events[-1].occurred_at,
            usernames=names,
            event_ids=[e.event_id for e in events],
        )
