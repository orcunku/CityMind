"""Application readiness endpoint."""

import os
import sqlite3
from contextlib import closing

from pathlib import Path

from fastapi import APIRouter, Response

from citymind.api.schemas import ReadinessResponse
from citymind.memory.database import DEFAULT_DB_PATH


router = APIRouter(tags=["Health"])


def _incident_database_ready(path: Path) -> bool:
    try:
        # A fresh data directory is valid. An existing database must support
        # the incident read path. Readiness never initializes or writes it.
        if not path.exists():
            return not path.is_symlink()
        if not path.is_file() or not os.access(path, os.R_OK | os.W_OK):
            return False
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.1)) as db:
            db.execute(
                "SELECT id, measurement_value, measured_at, data_status, severity, decision, created_at "
                "FROM incidents LIMIT 0"
            )
        return True
    except (OSError, sqlite3.Error):
        return False


@router.get(
    "/ready",
    response_model=ReadinessResponse,
)
def readiness(response: Response):
    incident_path = Path(os.getenv("CITYMIND_DB_PATH", str(DEFAULT_DB_PATH)))
    data_directory = incident_path.parent
    accessible = data_directory.is_dir() and os.access(data_directory, os.R_OK | os.W_OK | os.X_OK)

    checks = {
        "data_directory_accessible": accessible,
        "application_initialized": True,
        "incident_database_available": accessible and _incident_database_ready(incident_path),
    }

    ready = all(checks.values())

    if not ready:
        response.status_code = 503

    return ReadinessResponse(
        status="ready" if ready else "not_ready",
        checks=checks,
    )
