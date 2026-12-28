"""Run the agent: watch SSH logins and raise incidents. It blocks only in enforce mode."""

import logging
import os
import sys
import threading
from dataclasses import asdict
from pathlib import Path

from aegis.agent.auth_log import parse_journal_entry
from aegis.agent.client import check_server_url
from aegis.agent.heartbeat import beat_forever
from aegis.agent.identity import IdentityError, load_or_create_agent_id
from aegis.agent.journal import ReaderError, journal_lines
from aegis.agent.reporter import Reporter
from aegis.config import ConfigError, Mode, load_settings
from aegis.detection.engine import DetectionEngine
from aegis.detection.rules import RulesError, load_rules
from aegis.enforcement.audit import audit
from aegis.enforcement.nftables import FirewallError, NftFirewall
from aegis.logs import setup_logging
from aegis.records import ActionRecord
from aegis.response.engine import Action, Decision, ResponseEngine

log = logging.getLogger("aegis.agent")
AUDIT_FILE = Path("audit.log")


def enforce(
    decision: Decision, firewall: NftFirewall, responder: ResponseEngine
) -> str:
    """Carry out a block. A failure is recorded and never stops the agent."""
    details = asdict(decision)
    try:
        firewall.block(decision.ip, decision.seconds)
    except (FirewallError, ValueError) as error:
        responder.forget(decision.ip)
        details["error"] = str(error)
        outcome = "block_failed"
        log.error("BLOCK FAILED", extra={"details": details})
    else:
        outcome = "blocked"
        log.warning("BLOCKED (verified)", extra={"details": details})
    try:
        audit(AUDIT_FILE, outcome, **{k: v for k, v in details.items() if k != "action"})
    except OSError as error:
        log.error("cannot write audit file", extra={"details": {"why": str(error)}})
    return outcome


def connect(agent_id: str) -> Reporter | None:
    """Start heartbeats and reporting if a server and token are set."""
    server = os.environ.get("AEGIS_SERVER", "")
    token = os.environ.get("AEGIS_TOKEN", "")
    if not (server and token):
        log.info("no server configured, running on its own")
        return None
    server = check_server_url(server)
    stop = threading.Event()
    reporter = Reporter(server, token)
    threading.Thread(
        target=beat_forever, args=(server, agent_id, token, stop), daemon=True
    ).start()
    threading.Thread(target=reporter.run, args=(stop,), daemon=True).start()
    return reporter


def main() -> int:
    setup_logging()
    try:
        config = Path(os.environ.get("AEGIS_CONFIG", "config.yaml"))
        settings = load_settings(config if config.exists() else None)
        setup_logging(settings.log_level)
        responder = ResponseEngine(settings)
        firewall = None
        if settings.mode is Mode.ENFORCE:
            firewall = NftFirewall()
            firewall.setup()
            audit(AUDIT_FILE, "enforcement_started")
        log.info("mode", extra={"details": {"mode": settings.mode}})
        rules = load_rules(Path(os.environ.get("AEGIS_RULES", "rules.yaml")))
        engine = DetectionEngine(rules)
        agent_id = load_or_create_agent_id(Path("agent_id"))
        log.info("watching SSH logins", extra={"details": {"agent_id": agent_id}})
        reporter = connect(agent_id)
        for line in journal_lines():
            if event := parse_journal_entry(line, agent_id):
                print(event.model_dump_json(), flush=True)
                if reporter:
                    reporter.add(event)
                for incident in engine.process(event):
                    details = incident.model_dump(mode="json")
                    log.warning("INCIDENT", extra={"details": details})
                    decision = responder.decide(incident)
                    log.warning("DECISION", extra={"details": asdict(decision)})
                    outcome = None
                    if decision.action is Action.WOULD_BLOCK:
                        outcome = "would_block"
                    elif firewall and decision.action is Action.BLOCK:
                        outcome = enforce(decision, firewall, responder)
                    if reporter:
                        reporter.add(incident)
                        if outcome:
                            reporter.add(
                                ActionRecord(
                                    agent_id=agent_id,
                                    incident_id=incident.incident_id,
                                    outcome=outcome,
                                    ip=decision.ip,
                                    seconds=decision.seconds,
                                )
                            )
    except (
        ConfigError,
        FirewallError,
        OSError,
        IdentityError,
        ReaderError,
        RulesError,
        ValueError,
    ) as error:
        log.error(str(error))
        return 1
    except KeyboardInterrupt:
        log.info("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
