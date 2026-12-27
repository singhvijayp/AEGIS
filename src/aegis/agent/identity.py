"""Give each agent a permanent, unique ID.

The ID is a name, not a password. It proves nothing about who is calling.
"""

from pathlib import Path
from uuid import UUID, uuid4


class IdentityError(Exception):
    """The ID file cannot be read, written or understood."""


def load_or_create_agent_id(path: Path) -> str:
    """Return the ID stored in `path`, creating one on the first run.

    A damaged file is reported, never silently replaced, so a machine does
    not quietly change its identity.
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("x", encoding="utf-8") as file:
                file.write(str(uuid4()))
        except FileExistsError:
            pass
        return str(UUID(path.read_text(encoding="utf-8").strip()))
    except (OSError, ValueError) as error:
        raise IdentityError(f"Cannot use agent ID file {path}: {error}") from error
