"""Keep security events in a database, using SQLAlchemy.

SQLite for now. The rest of AEGIS only talks to EventStore.
"""

from pathlib import Path
from typing import Self

from sqlalchemy import URL, String, Text, create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.pool import NullPool

from aegis.events import SecurityEvent


class Base(DeclarativeBase):
    """Parent of all database tables."""


class EventRow(Base):
    """One stored security event."""

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    occurred_at: Mapped[str] = mapped_column(String(32), index=True)
    data: Mapped[str] = mapped_column(Text)


class EventStore:
    """Save and read back security events."""

    def __init__(self, path: Path) -> None:
        url = URL.create("sqlite", database=str(path))
        # NullPool closes each connection after use, so Windows can free the file.
        self._engine = create_engine(url, poolclass=NullPool)
        Base.metadata.create_all(self._engine)

    def add(self, event: SecurityEvent) -> bool:
        """Save an event. Return False if its ID is already stored."""
        row = EventRow(
            event_id=str(event.event_id),
            occurred_at=event.occurred_at.isoformat(timespec="microseconds"),
            data=event.model_dump_json(),
        )
        try:
            with Session(self._engine) as session, session.begin():
                session.add(row)
        except IntegrityError:
            return False
        return True

    def recent(self, limit: int = 50) -> list[SecurityEvent]:
        """Return up to `limit` events, newest first."""
        if limit < 1:
            raise ValueError("limit must be at least 1")
        query = select(EventRow.data).order_by(EventRow.occurred_at.desc())
        with Session(self._engine) as session:
            rows = session.scalars(query.limit(limit)).all()
        return [SecurityEvent.model_validate_json(data) for data in rows]

    def close(self) -> None:
        self._engine.dispose()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
