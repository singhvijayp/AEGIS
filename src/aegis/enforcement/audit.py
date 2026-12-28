"""A permanent record of every firewall action."""

import json
from datetime import UTC, datetime
from pathlib import Path


def audit(path: Path, action: str, **details: object) -> None:
    """Append one JSON line to the audit file."""
    entry = {"time": datetime.now(UTC).isoformat(), "action": action, **details}
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(entry) + "\n")
