"""Send authenticated requests to the AEGIS server."""

import json
import urllib.request
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urlsplit

LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


class ServerError(Exception):
    """The server did not accept a request."""

    def __init__(self, reason: str, status: int | None = None) -> None:
        super().__init__(reason)
        self.status = status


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


def post_json(server: str, path: str, payload: str, token: str) -> None:
    """POST `payload` to the server, or raise ServerError."""
    request = urllib.request.Request(
        check_server_url(server) + path,
        data=payload.encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    try:
        with _opener.open(request, timeout=10):
            pass
    except HTTPError as error:
        raise ServerError(str(error), error.code) from None
    except (OSError, HTTPException) as error:
        raise ServerError(str(error)) from None
    except ValueError:
        # The text of this error can contain the token, so do not repeat it.
        raise ServerError("bad request") from None


def heartbeat_payload(agent_id: str) -> str:
    return json.dumps({"agent_id": agent_id})
