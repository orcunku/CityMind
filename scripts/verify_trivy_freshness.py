"""Reject pinned advisory data outside its publisher update window."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys


def verify(metadata, now):
    updated = datetime.fromisoformat(metadata["UpdatedAt"])
    next_update = datetime.fromisoformat(metadata["NextUpdate"])
    if metadata["Version"] != 2 or not updated <= now < next_update:
        raise ValueError("Trivy database schema or update window is invalid")


if __name__ == "__main__":
    verify(json.loads(Path(sys.argv[1]).read_bytes()), datetime.now(timezone.utc))
