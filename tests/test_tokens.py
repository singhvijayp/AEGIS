"""Tests for agent tokens."""

import pytest

from aegis.server.tokens import agent_token, token_matches

SECRET = "s" * 32


def test_token_works_only_for_its_agent() -> None:
    token = agent_token(SECRET, "vm-1")
    assert token_matches(SECRET, "vm-1", token)
    assert not token_matches(SECRET, "vm-2", token)


def test_wrong_token_is_refused() -> None:
    assert not token_matches(SECRET, "vm-1", "guess-é")


def test_short_secret_is_refused() -> None:
    with pytest.raises(ValueError):
        agent_token("short", "vm-1")
