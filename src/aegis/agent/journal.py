"""Follow new SSH records in the Linux journal."""

import subprocess
from collections.abc import Iterator, Sequence

from aegis.agent.auth_log import SSH_PROGRAMS

# A fixed command, run without a shell. Nothing from outside is added to it.
COMMAND = (
    "journalctl",
    "--follow",
    "--lines=0",
    "--output=json",
    "--all",
    "_UID=0",
    *(f"_COMM={name}" for name in SSH_PROGRAMS),
)


class ReaderError(Exception):
    """The journal cannot be read."""


def journal_lines(command: Sequence[str] = COMMAND) -> Iterator[str]:
    """Yield journal records, one line at a time, as they arrive."""
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as error:
        raise ReaderError(f"Cannot start {command[0]}: {error}") from error
    with process:
        try:
            yield from process.stdout
            if process.wait() != 0:
                raise ReaderError(f"{command[0]} failed ({process.returncode})")
        finally:
            if process.poll() is None:
                process.terminate()
