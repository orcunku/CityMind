"""Offline-only end-to-end Vienna ingestion verification."""

import json
import tempfile

from pathlib import Path
from unittest.mock import patch

import httpx

from citymind.audit.integration import record_audit_event

from citymind.audit.logger import (
    configure_audit_logger,
    close_audit_logger,
)

from citymind.ingestion.vienna_csv_parser import (
    COLUMN_COUNT,
    EXPECTED_COLUMNS,
    EXPECTED_PERIODS,
    EXPECTED_UNITS,
    POLLUTANT_COLUMNS,
)

from citymind.ingestion.vienna_municipality import (
    PROVIDER_ID,
    SOURCE_URL,
    _fetch_vienna_once,
)

from citymind.runtime.context import get_active_budget

from citymind.runtime.config import RuntimeLimits

from citymind.runtime.context import (
    active_runtime,
    create_runtime_context,
)


def require(condition, message):

    if not condition:
        raise RuntimeError(message)


def synthetic_payload():

    row = [""] * COLUMN_COUNT
    row[0] = "TEST"

    for column in POLLUTANT_COLUMNS:

        row[column.timestamp_index] = (
            "04.12.2026, 13:30"
        )

        row[column.value_index] = "12,5"

    # Missing NO2.
    row[9] = "NE"

    # Invalid NOX.
    row[11] = "invalid"

    # Negative SO2.
    row[22] = "-3,35"

    # Carbon monoxide in mg/m3.
    row[24] = "0,42"
    row[25] = "0,42"

    lines = [
        "Lumes;v2.10;04.12.26-13:30:00",
        ";".join(EXPECTED_COLUMNS),
        ";".join(EXPECTED_PERIODS),
        ";".join(EXPECTED_UNITS),
        ";".join(row),
    ]

    return ("\n".join(lines) + "\n").encode(
        "cp1252"
    )


def verify():

    calls = []

    limits = RuntimeLimits(
        max_agent_steps=1,
        max_tool_calls=1,
        max_llm_calls=0,
        max_runtime_seconds=25.0,
        tool_timeout_seconds=20.0,
        max_retries=0,
        max_total_tokens=1,
        max_consecutive_failures=1,
    )

    def strict_audit(*args, **kwargs):

        if not record_audit_event(*args, **kwargs):
            raise RuntimeError(
                "Verification audit recording failed"
            )

        return True

    def handler(request):

        calls.append(request)

        require(
            request.method == "GET",
            "Unexpected HTTP method",
        )

        require(
            str(request.url) == SOURCE_URL,
            "Unexpected provider URL",
        )

        require(
            request.headers.get(
                "Accept-Encoding"
            ) == "identity",
            "Unexpected response encoding policy",
        )

        return httpx.Response(
            200,
            headers={
                "Content-Type": "text/csv",
            },
            stream=httpx.ByteStream(
                synthetic_payload()
            ),
        )

    def client_factory(policy, limits, *, total_timeout, charge_tool_call, **_):
        def dispatch(request):
            budget = get_active_budget()
            if charge_tool_call and budget is not None:
                budget.consume_tool_call()
            return handler(request)

        return httpx.Client(
            transport=httpx.MockTransport(dispatch),
            timeout=total_timeout,
            headers={"Accept-Encoding": "identity"},
            follow_redirects=False,
            trust_env=False,
        )

    with tempfile.TemporaryDirectory(
        prefix="citymind-vienna-verification-"
    ) as directory:

        audit_dir = Path(directory) / "audit"

        configure_audit_logger(audit_dir)

        try:

            context = create_runtime_context(limits)

            token = active_runtime.set(context)

            try:

                with (
                    patch(
                        "citymind.audit.instrumentation."
                        "record_audit_event",
                        side_effect=strict_audit,
                    ),
                    patch(
                        "citymind.ingestion.vienna_municipality."
                        "require_provider_access",
                    ),
                    patch(
                        "citymind.network.client."
                        "require_provider_access",
                    ),
                    patch(
                        "citymind.network.client."
                        "acquire_request_slot",
                    ),
                    patch(
                        "citymind.network.client.make_bound_client",
                        side_effect=client_factory,
                    ),
                ):

                    result = _fetch_vienna_once()

                context.budget.ensure_active()

                snapshot = context.budget.snapshot()

                require(
                    len(calls) == 1,
                    "Unexpected mocked request count",
                )

                require(
                    snapshot["tool_calls"] == 1,
                    "Unexpected tool call count",
                )

                for counter in (
                    "llm_calls",
                    "retries",
                    "total_tokens",
                    "reserved_tokens",
                ):

                    require(
                        snapshot[counter] == 0,
                        "Unexpected resource consumption",
                    )

                quality = result.quality

                expected = {
                    "total": 11,
                    "valid": 8,
                    "missing": 1,
                    "invalid": 1,
                    "quarantined": 1,
                    "temporal_unverified": 11,
                    "temporal_missing": 0,
                    "temporal_invalid": 0,
                }

                for key, value in expected.items():

                    require(
                        getattr(quality, key) == value,
                        f"Unexpected quality count: {key}",
                    )

                require(
                    quality.status == "degraded",
                    "Unexpected quality status",
                )

                require(
                    result.station_count == 1,
                    "Unexpected station count",
                )

                require(
                    not result.historical_candidates,
                    "Historical analysis gate failed",
                )

                require(
                    not result.live_alert_candidates,
                    "Live alert gate failed",
                )

                require(
                    not result.normalized_observations,
                    "Observation promotion gate failed",
                )

                for item in result.measurements:

                    require(
                        item.temporal.measured_at is None,
                        "Unexpected UTC timestamp",
                    )

                    require(
                        item.eligible_for_live_alert is False,
                        "Unexpected alert eligibility",
                    )

                    require(
                        item.eligible_for_historical_analysis
                        is False,
                        "Unexpected historical eligibility",
                    )

                co_values = [
                    item.normalized.value
                    for item in result.measurements
                    if item.normalized.source.pollutant
                    == "co"
                ]

                require(
                    co_values == [420.0, 420.0],
                    "CO conversion failed",
                )

                report = {
                    "mode": "offline",
                    "provider": PROVIDER_ID,
                    "source_url": SOURCE_URL,
                    "synthetic_data": True,
                    "mocked_http_requests": len(calls),
                    "station_count": result.station_count,
                    "quality": quality.to_dict(),
                    "co_values_ug_m3": co_values,
                    "historical_candidates": 0,
                    "live_alert_candidates": 0,
                    "normalized_observations": 0,
                    "runtime": snapshot,
                }

            finally:

                active_runtime.reset(token)

        finally:

            close_audit_logger()

        events = [
            json.loads(line)
            for line in (
                audit_dir / "audit.jsonl"
            ).read_text().splitlines()
            if line.strip()
        ]

        network_events = [
            event for event in events
            if event["component"] == "network"
        ]

        require(
            len(network_events) == 2,
            "Unexpected network audit event count",
        )

        require(
            [
                event["event_type"]
                for event in network_events
            ] == [
                "network.request",
                "network.completed",
            ],
            "Unexpected network audit sequence",
        )

        require(
            all(
                event["metadata"].get("provider")
                == PROVIDER_ID
                for event in network_events
            ),
            "Missing provider audit attribution",
        )

        correlation_ids = {
            event["correlation_id"]
            for event in network_events
        }

        require(
            len(correlation_ids) == 1
            and all(correlation_ids),
            "Audit correlation mismatch",
        )

        require(
            network_events[-1]["outcome"] == "success",
            "Network operation unsuccessful",
        )

        report["audit"] = {
            "isolated": True,
            "network_events": network_events,
        }

        return report


if __name__ == "__main__":

    print(
        json.dumps(
            verify(),
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        )
    )
