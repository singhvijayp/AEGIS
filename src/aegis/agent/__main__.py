"""Run the agent: print SSH login events as they happen. It blocks nothing."""

import logging
import sys
from pathlib import Path

from aegis.agent.auth_log import parse_journal_entry
from aegis.agent.identity import IdentityError, load_or_create_agent_id
from aegis.agent.journal import ReaderError, journal_lines
from aegis.logs import setup_logging

log = logging.getLogger("aegis.agent")


def main() -> int:
    setup_logging()
    try:
        agent_id = load_or_create_agent_id(Path("agent_id"))
        log.info("watching SSH logins", extra={"details": {"agent_id": agent_id}})
        for line in journal_lines():
            if event := parse_journal_entry(line, agent_id):
                print(event.model_dump_json(), flush=True)
    except (IdentityError, ReaderError) as error:
        log.error(str(error))
        return 1
    except KeyboardInterrupt:
        log.info("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
