"""Bounded local evidence collection."""

import json
import os
import stat
from datetime import datetime
from pathlib import Path
from types import MappingProxyType

from citymind.runtime.context import get_active_budget
from citymind.investigation.state import AttemptOutcome, EvidenceRecord, SourceName


MAX_FILE_BYTES = 2_000_000
MAX_DIRECTORY_ENTRIES = 5000
MAX_CANDIDATE_FILES = 10

SOURCE_PREFIXES = MappingProxyType({
    "weather": "weather_",
    "pm25_history": "openaq_pm25_",
})


def read_source_records(
    source: SourceName,
    *,
    raw_directory: str | Path = "data/raw",
) -> list[dict] | AttemptOutcome:
    """Read bounded records from a trusted local directory."""

    if source not in SOURCE_PREFIXES:
        raise ValueError("Unsupported evidence source")

    budget = get_active_budget()

    if budget is not None:
        budget.consume_tool_call()

    directory = Path(raw_directory)

    prefix = SOURCE_PREFIXES[source]
    candidates = []

    try:
        scan = os.scandir(directory)
    except (FileNotFoundError, NotADirectoryError):
        if budget is not None:
            budget.ensure_active()
        return {"status": "empty", "reason": "no_local_records"}
    except (OSError, ValueError):
        return {"status": "unavailable", "reason": "cache_read_failed"}

    try:
        with scan as entries:
            for index, entry in enumerate(entries):
                if budget is not None:
                    budget.ensure_active()

                if index >= MAX_DIRECTORY_ENTRIES:
                    return {"status": "unavailable", "reason": "cache_scan_limit"}

                if not entry.name.startswith(prefix):
                    continue
                if not entry.name.endswith(".json"):
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue

                candidates.append(entry.name)
    except OSError:
        return {"status": "unavailable", "reason": "cache_read_failed"}

    candidates = sorted(
        candidates,
        reverse=True,
    )[:MAX_CANDIDATE_FILES]

    records = []
    read_failed = False

    for name in candidates:
        if budget is not None:
            budget.ensure_active()

        path = directory / name

        try:
            fd = os.open(
                path,
                os.O_RDONLY
                | os.O_NOFOLLOW
                | os.O_NONBLOCK,
            )

            with os.fdopen(fd, "rb") as handle:
                metadata = os.fstat(handle.fileno())

                if not stat.S_ISREG(metadata.st_mode):
                    continue

                if metadata.st_size > MAX_FILE_BYTES:
                    continue

                raw = handle.read(MAX_FILE_BYTES + 1)

            if len(raw) > MAX_FILE_BYTES:
                continue

            if budget is not None:
                budget.ensure_active()
            record = json.loads(raw)

        except OSError:
            read_failed = True
            continue
        except (ValueError, RecursionError):
            continue

        if type(record) is dict:
            records.append(record)

    if budget is not None:
        budget.ensure_active()

    if records:
        return records
    if read_failed:
        return {"status": "unavailable", "reason": "cache_read_failed"}
    if candidates:
        return {"status": "rejected", "reason": "invalid_local_records"}
    return {"status": "empty", "reason": "no_local_records"}


def collect_evidence(
    source: SourceName,
    reference_time: datetime,
    *,
    raw_directory="data/raw",
    max_records=4,
) -> list[EvidenceRecord] | AttemptOutcome:
    """Return bounded normalized candidates or the outcome of an empty batch."""

    from citymind.investigation.normalizer import (
        normalize_weather,
        normalize_pm25_history,
    )

    if (
        type(max_records) is not int
        or not 1 <= max_records <= 10
    ):
        raise ValueError("Invalid evidence record limit")

    budget = get_active_budget()

    records = read_source_records(
        source,
        raw_directory=raw_directory,
    )
    if isinstance(records, dict):
        return records

    normalized = []

    for record in records:
        if budget is not None:
            budget.ensure_active()

        try:
            if source == "weather":
                evidence = normalize_weather(
                    record,
                    reference_time,
                )

                if evidence is not None:
                    normalized.append(evidence)

            elif source == "pm25_history":
                normalized.extend(
                    normalize_pm25_history(
                        record,
                        reference_time,
                    )
                )

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ):
            continue

    if budget is not None:
        budget.ensure_active()

    if not normalized:
        return {"status": "rejected", "reason": "no_eligible_evidence"}

    unique = {}

    for evidence in normalized:
        identity = (
            evidence["source"],
            evidence["kind"],
            evidence["observed_at"],
            evidence["payload"].get("sensor_id"),
        )

        unique.setdefault(identity, []).append(evidence)

    candidates = []

    for group in unique.values():
        ids = {
            evidence["evidence_id"]
            for evidence in group
        }

        # Reject conflicting values for the same observation.
        if len(ids) == 1:
            candidates.append(group[0])

    candidates.sort(
        key=lambda item: item["observed_at"],
        reverse=True,
    )

    if budget is not None:
        budget.ensure_active()

    if not candidates:
        return {"status": "conflicting", "reason": "conflicting_observations"}

    return candidates[:max_records]
