"""The server's web application.

Only a health check for now. Nothing that reads or changes data may be added
before agent authentication exists.
"""

from fastapi import FastAPI

from aegis import __version__


def create_app() -> FastAPI:
    """Build a new application, so each test can have its own."""
    app = FastAPI(title="AEGIS", version=__version__)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    return app
