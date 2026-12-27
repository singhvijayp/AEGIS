"""Print the newest stored events. Run on the server computer.

Usage: python -m aegis.server.show
"""

import os
from pathlib import Path

from aegis.storage import EventStore

if __name__ == "__main__":
    with EventStore(Path(os.environ.get("AEGIS_DB", "aegis.db"))) as store:
        for event in store.recent(20):
            print(event.model_dump_json())
