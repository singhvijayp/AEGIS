"""The server's web application.

Anything that reads or changes data must check the agent's token.
"""

import logging
import os

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from aegis import __version__
from aegis.logs import setup_logging
from aegis.server.tokens import MIN_SECRET_LENGTH, token_matches

log = logging.getLogger("aegis.server")


class Heartbeat(BaseModel):
    """An agent saying it is alive."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")


def create_app(secret: str | None = None) -> FastAPI:
    """Build a new application, so each test can have its own."""
    setup_logging()
    if secret is None:
        secret = os.environ.get("AEGIS_SECRET", "")
    app = FastAPI(title="AEGIS", version=__version__)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/heartbeat")
    def heartbeat(
        beat: Heartbeat, authorization: str | None = Header(default=None)
    ) -> dict[str, str]:
        if len(secret) < MIN_SECRET_LENGTH:
            raise HTTPException(503, "server has no AEGIS_SECRET")
        scheme, _, token = (authorization or "").partition(" ")
        if scheme != "Bearer" or not token_matches(secret, beat.agent_id, token):
            log.warning("rejected heartbeat")
            raise HTTPException(401, "invalid token")
        log.info("agent alive", extra={"details": {"agent_id": beat.agent_id}})
        return {"status": "ok"}

    return app
