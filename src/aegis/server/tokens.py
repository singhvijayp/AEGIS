"""Give every agent its own secret token.

A token is calculated from the server's secret and the agent's ID, so one
agent's token does not work for another. To cancel tokens, change the
secret; that cancels all of them.

Usage: python -m aegis.server.tokens AGENT_ID
"""

import hashlib
import hmac
import os
import sys

MIN_SECRET_LENGTH = 32


def agent_token(secret: str, agent_id: str) -> str:
    """Return the token belonging to `agent_id`."""
    if len(secret) < MIN_SECRET_LENGTH:
        raise ValueError(f"secret needs at least {MIN_SECRET_LENGTH} characters")
    return hmac.new(secret.encode(), agent_id.encode(), hashlib.sha256).hexdigest()


def token_matches(secret: str, agent_id: str, token: str) -> bool:
    """Check a token without leaking, through timing, how close a guess was."""
    expected = agent_token(secret, agent_id)
    return hmac.compare_digest(expected.encode(), token.encode())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m aegis.server.tokens AGENT_ID")
    try:
        print(agent_token(os.environ.get("AEGIS_SECRET", ""), sys.argv[1]))
    except ValueError as error:
        sys.exit(f"AEGIS_SECRET: {error}")
