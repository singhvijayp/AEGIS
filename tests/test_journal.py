"""Tests for the journal reader, using a stand-in for journalctl."""

import sys

import pytest

from aegis.agent.journal import ReaderError, journal_lines


def fake(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def test_lines_are_passed_on() -> None:
    lines = journal_lines(fake("print('one'); print('two')"))
    assert [line.strip() for line in lines] == ["one", "two"]


def test_failure_is_reported() -> None:
    with pytest.raises(ReaderError):
        list(journal_lines(fake("raise SystemExit(3)")))


def test_missing_program_is_reported() -> None:
    with pytest.raises(ReaderError):
        list(journal_lines(["no-such-program-aegis"]))
