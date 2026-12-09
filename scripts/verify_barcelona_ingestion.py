"""Offline-only end-to-end Barcelona ingestion verification."""

import json
import tempfile

from datetime import date
from pathlib import Path
from unittest.mock import patch

import httpx

from citymind.audit.integration import record_audit_event

from citymind.audit.logger import (
    configure_audit_logger,
    close_audit_logger,
)

from citymind.ingestion.barcelona_json_parser import (
    HOURLY_FIELDS,
)

from citymind.ingestion.barcelona_xvpca import (
    PROVIDER_ID,
    _fetch_barcelona_once,
)

from citymind.network.barcelona_query import (
    build_barcelona_url,
)

from citymind.runtime.context import get_active_budget

from citymind.runtime.config import RuntimeLimits

from citymind.runtime.context import (
    active_runtime,
    create_runtime_context,
)


REQUESTED_DATE = date(2026, 12, 3)
SOURCE_URL = build_barcelona_url(REQUESTED_DATE)


def require(condition, message):

    if not condition:
        raise RuntimeError(message)


def synthetic_payload():

    base = {
        "codi_ine": "08019",
        "codi_eoi": "TEST01",
        "nom_estacio": "Synthetic Station",
        "data": "2026-12-03T00:00:00.000",
    }

    no2 = {
        **base,
        "contaminant": "NO2",
        "magnitud": "8",
        "unitats": "µg/m³",
        **{
            field: "12.5"
            for field in HOURLY_FIELDS
        },
    }

    del no2["h01"]

    no2["h02"] = None
    no2["h03"] = ""
    no2["h04"] = "NaN"
    no2["h05"] = "-3.5"

    co = {
        **base,
        "contaminant": "CO",
        "magnitud": "SYNTHETIC_CO",
        "unitats": "mg/m³",
        **{
            field: "0.42"
            for field in HOURLY_FIELDS
        },
    }

    return json.dumps(
        [no2, co],
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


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
            "Unexpected canonical URL",
        )

        require(
            request.headers.get(
                "Accept-Encoding"
            ) == "identity",
            "Unexpected encoding policy",
        )

        payload = synthetic_payload()

        return httpx.Response(
            200,
            headers={
                "Content-Type":
                    "application/json; charset=utf-8",
                "Content-Length": str(len(payload)),
            },
            stream=httpx.ByteStream(payload),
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
        prefix="citymind-barcelona-verification-"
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
                        "citymind.ingestion.barcelona_xvpca."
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

                    result = _fetch_barcelona_once(
                        REQUESTED_DATE
                    )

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
                    "agent_steps",
                    "llm_calls",
                    "retries",
                    "total_tokens",
                    "reserved_tokens",
                    "active_token_reservations",
                ):

                    require(
                        snapshot[counter] == 0,
                        f"Unexpected runtime counter: {counter}",
                    )

                require(
                    result.requested_date == REQUESTED_DATE,
                    "Requested date mismatch",
                )

                require(
                    result.record_count == 2,
                    "Unexpected source record count",
                )

                require(
                    result.station_count == 1,
                    "Unexpected station count",
                )

                require(
                    result.possible_truncation is False,
                    "Unexpected truncation flag",
                )

                expected = {
                    "total": 48,
                    "valid": 43,
                    "missing": 3,
                    "invalid": 1,
                    "quarantined": 1,
                    "absent_hour_fields": 1,
                    "explicit_null_fields": 1,
                    "blank_measurements": 1,
                    "temporal_unverified": 48,
                    "temporal_invalid": 0,
                }

                for key, value in expected.items():

                    require(
                        getattr(result.quality, key) == value,
                        f"Unexpected quality count: {key}",
                    )

                require(
                    result.quality.status == "degraded",
                    "Unexpected quality status",
                )

                require(
                    result.quality.valid_ratio
                    == round(43 / 48, 6),
                    "Unexpected valid ratio",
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
                    if item.normalized.pollutant == "co"
                ]

                require(
                    co_values == [420.0] * 24,
                    "CO normalization failed",
                )

                report = {
                    "mode": "offline",
                    "synthetic_data": True,
                    "provider": PROVIDER_ID,
                    "source_url": SOURCE_URL,
                    "requested_date":
                        REQUESTED_DATE.isoformat(),
                    "mocked_http_requests": len(calls),
                    "record_count": result.record_count,
                    "station_count": result.station_count,
                    "possible_truncation":
                        result.possible_truncation,
                    "quality": result.quality.to_dict(),
                    "co_measurement_count": len(co_values),
                    "co_values_ug_m3": sorted(set(co_values)),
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
            "Unexpected network audit count",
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
            "Provider audit attribution failed",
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
            network_events[0]["outcome"] == "started",
            "Unexpected request audit outcome",
        )

        require(
            network_events[-1]["outcome"] == "success",
            "Mocked network operation failed",
        )

        require(
            network_events[-1]["metadata"].get(
                "status_code"
            ) == 200,
            "Unexpected audited HTTP status",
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
