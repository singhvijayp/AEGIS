"""Keep AEGIS records in a database, using SQLAlchemy.

SQLite for now. The rest of AEGIS only talks to EventStore.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Self, TypeVar

from pydantic import BaseModel
from sqlalchemy import URL, String, Text, create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import NullPool

from aegis.detection.engine import Incident
from aegis.events import SecurityEvent
from aegis.records import ActionRecord

Model = TypeVar("Model", bound=BaseModel)


def _stamp(time: datetime) -> str:
    """A fixed-width UTC time, so that text order is time order."""
    return time.astimezone(UTC).isoformat(timespec="microseconds")


class Base(DeclarativeBase):
    """Parent of all database tables."""


class EventRow(Base):
    """One stored security event."""

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    occurred_at: Mapped[str] = mapped_column(String(32), index=True)
    data: Mapped[str] = mapped_column(Text)


class IncidentRow(Base):
    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    occurred_at: Mapped[str] = mapped_column(String(32), index=True)
    data: Mapped[str] = mapped_column(Text)


class ActionRow(Base):
    __tablename__ = "actions"

    action_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    occurred_at: Mapped[str] = mapped_column(String(32), index=True)
    data: Mapped[str] = mapped_column(Text)


class AgentRow(Base):
    __tablename__ = "agents"

    agent_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_seen: Mapped[str] = mapped_column(String(32))


class EventStore:
    """Save and read back AEGIS records."""

    def __init__(self, path: Path) -> None:
        url = URL.create("sqlite", database=str(path))
        # NullPool closes each connection after use, so Windows can free the file.
        self._engine = create_engine(url, poolclass=NullPool)
        Base.metadata.create_all(self._engine)

    def add(self, event: SecurityEvent) -> bool:
        """Save an event. Return False if its ID is already stored."""
        return self._insert(
            EventRow(
                event_id=str(event.event_id),
                occurred_at=_stamp(event.occurred_at),
                data=event.model_dump_json(),
            )
        )

    def add_incident(self, incident: Incident) -> bool:
        return self._insert(
            IncidentRow(
                incident_id=str(incident.incident_id),
                occurred_at=_stamp(incident.last_seen),
                data=incident.model_dump_json(),
            )
        )

    def add_action(self, action: ActionRecord) -> bool:
        return self._insert(
            ActionRow(
                action_id=str(action.action_id),
                occurred_at=_stamp(action.occurred_at),
                data=action.model_dump_json(),
            )
        )

    def recent(self, limit: int = 50) -> list[SecurityEvent]:
        """Return up to `limit` events, newest first."""
        return self._newest(EventRow, SecurityEvent, limit)

    def recent_incidents(self, limit: int = 50) -> list[Incident]:
        return self._newest(IncidentRow, Incident, limit)

    def recent_actions(self, limit: int = 50) -> list[ActionRecord]:
        return self._newest(ActionRow, ActionRecord, limit)

    def seen(self, agent_id: str) -> None:
        """Remember that an agent has just been in touch."""
        with Session(self._engine) as session, session.begin():
            session.merge(
                AgentRow(agent_id=agent_id, last_seen=_stamp(datetime.now(UTC)))
            )

    def agents(self) -> list[dict[str, str]]:
        query = select(AgentRow).order_by(AgentRow.agent_id)
        with Session(self._engine) as session:
            return [
                {"agent_id": row.agent_id, "last_seen": row.last_seen}
                for row in session.scalars(query)
            ]

    def _insert(self, row: Base) -> bool:
        try:
            with Session(self._engine) as session, session.begin():
                session.add(row)
        except IntegrityError:
            return False
        return True

    def _newest(
        self,
        table: type[EventRow] | type[IncidentRow] | type[ActionRow],
        model: type[Model],
        limit: int,
    ) -> list[Model]:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        query = select(table.data).order_by(table.occurred_at.desc()).limit(limit)
        with Session(self._engine) as session:
            rows = session.scalars(query).all()
        return [model.model_validate_json(data) for data in rows]

    def close(self) -> None:
        self._engine.dispose()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
