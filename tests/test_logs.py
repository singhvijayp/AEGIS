"""Tests for structured logging."""

import io
import json
import logging

from aegis.logs import setup_logging


def start(level: str = "INFO") -> tuple[io.StringIO, logging.Logger]:
    stream = io.StringIO()
    setup_logging(level, stream)
    return stream, logging.getLogger("aegis.test")


def test_entry_has_expected_fields() -> None:
    stream, log = start()
    log.warning("login failed", extra={"details": {"ip": "192.0.2.1"}})
    entry = json.loads(stream.getvalue())
    assert entry["level"] == "WARNING"
    assert entry["message"] == "login failed"
    assert entry["details"] == {"ip": "192.0.2.1"}
    assert entry["time"].endswith("+00:00")


def test_line_breaks_cannot_forge_entries() -> None:
    stream, log = start()
    name = 'bob\n{"level": "INFO"}\u2028end'
    log.info("user %s", name, extra={"details": {"user": name}})
    assert len(stream.getvalue().splitlines()) == 1
    assert json.loads(stream.getvalue())["details"]["user"] == name


def test_level_filters_quiet_messages() -> None:
    stream, log = start("ERROR")
    log.info("hidden")
    assert stream.getvalue() == ""


def test_setup_twice_does_not_duplicate() -> None:
    start()
    stream, log = start()
    log.info("once")
    assert len(stream.getvalue().splitlines()) == 1


def test_errors_are_recorded() -> None:
    stream, log = start()
    try:
        raise ValueError("boom")
    except ValueError:
        log.exception("failed")
    assert "boom" in json.loads(stream.getvalue())["error"]
