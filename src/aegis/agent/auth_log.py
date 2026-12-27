"""Turn SSH login records from journald into SecurityEvents.

The input is one line of `journalctl -o json`. Usernames are chosen by
whoever is trying to log in, so everything here treats them as hostile.
"""

import json
import re
from datetime import UTC, datetime, timedelta

from aegis.events import EventType, SecurityEvent, Severity

SSH_PROGRAMS = ("sshd", "sshd-session")
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

# The greedy username means the LAST "from ... port" wins, which is the one
# sshd wrote itself. A name such as "x from 10.0.0.1 port 1 ssh2" cannot
# shift the blame to another address.
FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+ ssh2"
)
ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>.*) "
    r"from (?P<ip>\S+) port \d+ ssh2(?:: \S+ SHA256:\S+)?"
)
PATTERNS = (
    (FAILED, EventType.SSH_AUTH_FAILURE, Severity.LOW),
    (ACCEPTED, EventType.SSH_AUTH_SUCCESS, Severity.INFO),
)


def parse_journal_entry(line: str, agent_id: str) -> SecurityEvent | None:
    """Return the event described by `line`, or None if it is not one.

    Only records from a root-owned SSH process are believed. Any ordinary
    user can write a fake "Failed password" message to the journal, but
    cannot fake the `_UID` field that journald adds itself.
    """
    try:
        entry = json.loads(line)
        if entry.get("_UID") != "0" or entry.get("_COMM") not in SSH_PROGRAMS:
            return None
        message = entry["MESSAGE"]
        # journald sends text that is not valid UTF-8 as a list of bytes.
        if isinstance(message, list):
            message = bytes(message).decode("utf-8", errors="replace")
        micros = int(entry["__REALTIME_TIMESTAMP"])
        occurred_at = EPOCH + timedelta(microseconds=micros)
        for pattern, event_type, severity in PATTERNS:
            if match := pattern.fullmatch(message):
                return SecurityEvent(
                    event_type=event_type,
                    occurred_at=occurred_at,
                    agent_id=agent_id,
                    source_ip=match["ip"],
                    # Cut long names; rejecting them would hide the attempt.
                    username=match["user"][:256],
                    severity=severity,
                )
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return None
    return None
