"""The server's web application.

Anything that reads or changes data must check the agent's token.
"""

import hmac
import logging
import os
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from aegis import __version__
from aegis.detection.engine import Incident
from aegis.events import SecurityEvent
from aegis.logs import setup_logging
from aegis.records import ActionRecord
from aegis.server.tokens import MIN_SECRET_LENGTH, token_matches
from aegis.storage import EventStore

log = logging.getLogger("aegis.server")


class Heartbeat(BaseModel):
    """An agent saying it is alive."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")


def create_app(
    secret: str | None = None,
    database: Path | None = None,
    admin_token: str | None = None,
) -> FastAPI:
    """Build a new application, so each test can have its own."""
    setup_logging()
    if secret is None:
        secret = os.environ.get("AEGIS_SECRET", "")
    if admin_token is None:
        admin_token = os.environ.get("AEGIS_ADMIN_TOKEN", "")
    store = EventStore(database or Path(os.environ.get("AEGIS_DB", "aegis.db")))
    app = FastAPI(title="AEGIS", version=__version__)

    def require_agent(agent_id: str, authorization: str | None) -> None:
        """Refuse the request unless it carries this agent's own token."""
        if len(secret) < MIN_SECRET_LENGTH:
            raise HTTPException(503, "server has no AEGIS_SECRET")
        scheme, _, token = (authorization or "").partition(" ")
        if scheme != "Bearer" or not token_matches(secret, agent_id, token):
            log.warning("rejected request")
            raise HTTPException(401, "invalid token")

    def require_admin(authorization: str | None) -> None:
        """Only the administrator may read. Agent tokens do not work here."""
        if len(admin_token) < MIN_SECRET_LENGTH:
            raise HTTPException(503, "server has no AEGIS_ADMIN_TOKEN")
        scheme, _, token = (authorization or "").partition(" ")
        matches = hmac.compare_digest(token.encode(), admin_token.encode())
        if scheme != "Bearer" or not matches:
            log.warning("rejected request")
            raise HTTPException(401, "invalid token")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/heartbeat")
    def heartbeat(
        beat: Heartbeat, authorization: str | None = Header(default=None)
    ) -> dict[str, str]:
        require_agent(beat.agent_id, authorization)
        store.seen(beat.agent_id)
        log.info("agent alive", extra={"details": {"agent_id": beat.agent_id}})
        return {"status": "ok"}

    @app.post("/events")
    def receive_event(
        event: SecurityEvent, authorization: str | None = Header(default=None)
    ) -> dict[str, str]:
        require_agent(event.agent_id, authorization)
        stored = store.add(event)
        log.info(
            "event received",
            extra={"details": {"event_id": str(event.event_id), "new": stored}},
        )
        return {"status": "stored" if stored else "duplicate"}

    @app.post("/incidents")
    def receive_incident(
        incident: Incident, authorization: str | None = Header(default=None)
    ) -> dict[str, str]:
        require_agent(incident.agent_id, authorization)
        stored = store.add_incident(incident)
        return {"status": "stored" if stored else "duplicate"}

    @app.post("/actions")
    def receive_action(
        action: ActionRecord, authorization: str | None = Header(default=None)
    ) -> dict[str, str]:
        require_agent(action.agent_id, authorization)
        stored = store.add_action(action)
        return {"status": "stored" if stored else "duplicate"}

    @app.get("/events")
    def list_events(
        limit: int = Query(50, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ) -> list[SecurityEvent]:
        require_admin(authorization)
        return store.recent(limit)

    @app.get("/incidents")
    def list_incidents(
        limit: int = Query(50, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ) -> list[Incident]:
        require_admin(authorization)
        return store.recent_incidents(limit)

    @app.get("/actions")
    def list_actions(
        limit: int = Query(50, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ) -> list[ActionRecord]:
        require_admin(authorization)
        return store.recent_actions(limit)

    @app.get("/agents")
    def list_agents(
        authorization: str | None = Header(default=None),
    ) -> list[dict[str, str]]:
        require_admin(authorization)
        return store.agents()

    # The built dashboard, if there is one. Mounted last so the API comes first.
    dashboard = Path(os.environ.get("AEGIS_DASHBOARD", "dashboard/dist"))
    if dashboard.is_dir():
        app.mount("/", StaticFiles(directory=dashboard, html=True))

    return app
