"""Tests for the agent ID."""

from pathlib import Path
from uuid import UUID

import pytest

from aegis.agent.identity import IdentityError, load_or_create_agent_id


def test_id_is_created_and_kept(tmp_path: Path) -> None:
    path = tmp_path / "state" / "agent_id"
    first = load_or_create_agent_id(path)
    assert UUID(first)
    assert load_or_create_agent_id(path) == first


def test_two_machines_get_different_ids(tmp_path: Path) -> None:
    assert load_or_create_agent_id(tmp_path / "a") != load_or_create_agent_id(
        tmp_path / "b"
    )


@pytest.mark.parametrize("content", ["", "not-an-id"])
def test_damaged_file_is_not_replaced(tmp_path: Path, content: str) -> None:
    path = tmp_path / "agent_id"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(IdentityError):
        load_or_create_agent_id(path)
    assert path.read_text(encoding="utf-8") == content
