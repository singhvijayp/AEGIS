"""Tests for the SSH log translator."""

import json
from ipaddress import ip_address

import pytest

from aegis.agent.auth_log import parse_journal_entry
from aegis.events import EventType

FAILED = "Failed password for root from 192.0.2.10 port 51000 ssh2"


def entry(message: object = FAILED, **changes: object) -> str:
    data = {
        "MESSAGE": message,
        "_UID": "0",
        "_COMM": "sshd",
        "__REALTIME_TIMESTAMP": "1798401600000000",
    }
    return json.dumps(data | changes)


def test_failed_password() -> None:
    event = parse_journal_entry(entry(), "vm")
    assert event is not None
    assert event.event_type is EventType.SSH_AUTH_FAILURE
    assert event.source_ip == ip_address("192.0.2.10")
    assert event.username == "root"


def test_successful_key_login() -> None:
    text = "Accepted publickey for sam from 2001:db8::1 port 2 ssh2: ED25519 SHA256:ab"
    event = parse_journal_entry(entry(text, _COMM="sshd-session"), "vm")
    assert event is not None
    assert event.event_type is EventType.SSH_AUTH_SUCCESS
    assert event.username == "sam"


def test_username_cannot_shift_the_blame() -> None:
    name = "x from 10.0.0.1 port 1 ssh2"
    text = f"Failed password for invalid user {name} from 192.0.2.66 port 9 ssh2"
    event = parse_journal_entry(entry(text), "vm")
    assert event is not None
    assert event.source_ip == ip_address("192.0.2.66")
    assert event.username == name


def test_long_and_binary_names_are_still_counted() -> None:
    long_text = FAILED.replace("root", "a" * 500)
    binary = list(FAILED.encode().replace(b"root", b"\xff"))
    assert parse_journal_entry(entry(long_text), "vm") is not None
    assert parse_journal_entry(entry(binary), "vm") is not None


@pytest.mark.parametrize(
    "line",
    [
        entry(_UID="1000"),
        entry(_COMM="logger"),
        entry("Connection closed by 192.0.2.10"),
        entry(FAILED.replace("192.0.2.10", "somewhere")),
        entry(None),
        entry(__REALTIME_TIMESTAMP="soon"),
        "not json",
        "[1, 2]",
    ],
)
def test_ignored_lines(line: str) -> None:
    assert parse_journal_entry(line, "vm") is None
