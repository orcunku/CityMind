"""Controlled Izmir ingestion verification."""

import argparse
import json
import tempfile

from datetime import date, datetime
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

import httpx

from citymind.audit.logger import (
    configure_audit_logger,
    close_audit_logger,
)
from citymind.audit.metadata import (
    sanitize_audit_metadata,
)
from citymind.ingestion.izmir_pipeline import (
    ingest_izmir_observations,
)
from citymind.ingestion.izmir_municipality import (
    build_source_url,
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


def verify(requested_date, live=False):
    """Require successful network auditing for verification."""

    from citymind.audit.integration import record_audit_event

    def strict_audit(*args, **kwargs):
        if not record_audit_event(*args, **kwargs):
            raise RuntimeError(
                "Verification audit recording failed"
            )
        return True

    with patch(
        "citymind.audit.instrumentation.record_audit_event",
        side_effect=strict_audit,
    ):
        return _verify(requested_date, live=live)


def _verify(requested_date, live=False):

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

    require(
        sanitize_audit_metadata({
            "provider": "izmir_municipality",
        }) == {
            "provider": "izmir_municipality",
        },
        "Provider audit attribution unavailable",
    )

    with tempfile.TemporaryDirectory(
        prefix="citymind-izmir-verification-",
    ) as directory:

        audit_dir = Path(directory) / "audit"

        configure_audit_logger(audit_dir)

        try:
            context = create_runtime_context(limits)
            token = active_runtime.set(context)

            try:
                if live:
                    result = ingest_izmir_observations(
                        requested_date
                    )
                else:
                    result = offline_ingestion(
                        requested_date
                    )

                context.budget.ensure_active()

                snapshot = context.budget.snapshot()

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

                require(
                    not result.live_alert_candidates,
                    "Unexpected live alert eligibility",
                )

                for item in result.assessed_observations:
                    observation = item.observation

                    require(
                        observation.requested_date
                        == requested_date,
                        "Requested date mismatch",
                    )

                    require(
                        observation.source_url
                        == build_source_url(requested_date),
                        "Source URL mismatch",
                    )

                    require(
                        observation.eligible_for_live_alert
                        is False,
                        "Live alert policy violation",
                    )

                report = {
                    "mode": "live" if live else "offline",
                    "requested_date": (
                        requested_date.isoformat()
                    ),
                    "quality": result.quality.to_dict(),
                    "historical_candidates": len(
                        result.historical_candidates
                    ),
                    "live_alert_candidates": len(
                        result.live_alert_candidates
                    ),
                    "runtime": snapshot,
                    "observations": [
                        {
                            "observation_id": (
                                item.observation_id
                            ),
                            "observation": (
                                item.observation.model_dump(
                                    mode="json"
                                )
                            ),
                            "freshness": (
                                item.freshness.status
                            ),
                        }
                        for item
                        in result.assessed_observations
                    ],
                }

            finally:
                active_runtime.reset(token)

        finally:
            close_audit_logger()

        audit_path = audit_dir / "audit.jsonl"

        events = [
            json.loads(line)
            for line in audit_path.read_text().splitlines()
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
                == "izmir_municipality"
                for event in network_events
            ),
            "Missing network provider attribution",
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


def offline_ingestion(requested_date):

    calls = []

    payload = [
        {
            "OlcumTarihi": (
                requested_date.isoformat()
                + "T00:00:00"
            ),
            "BolgeId": 6,
            "BolgeAdi": "Cigli",
            "GazId": 1,
            "GazAdi": "PM10",
            "OlcumDegeri": "11",
        }
    ]

    def handler(request):
        calls.append(request)

        require(
            len(calls) == 1,
            "Unexpected second HTTP request",
        )

        require(
            request.method == "GET",
            "Unexpected HTTP method",
        )

        require(
            str(request.url)
            == build_source_url(requested_date),
            "Unexpected request URL",
        )

        return httpx.Response(
            200,
            headers={
                "Content-Type": "application/json",
            },
            stream=httpx.ByteStream(
                json.dumps(payload).encode("utf-8")
            ),
        )

    def create_mock_client(policy, limits, *, total_timeout, charge_tool_call, **_):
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

    with (
        patch(
            "citymind.network.client.acquire_request_slot",
            return_value=None,
        ),
        patch(
            "citymind.network.client.make_bound_client",
            side_effect=create_mock_client,
        ),
    ):
        result = ingest_izmir_observations(
            requested_date
        )

    require(
        len(calls) == 1,
        "Unexpected mock request count",
    )

    require(
        result.batch.accepted_count == 1,
        "Unexpected normalized record count",
    )

    require(
        result.quality.valid_count == 1,
        "Unexpected valid observation count",
    )

    return result


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--date",
        required=True,
        type=date.fromisoformat,
    )

    parser.add_argument(
        "--live",
        action="store_true",
    )

    args = parser.parse_args()

    today = datetime.now(
        ZoneInfo("Europe/Istanbul")
    ).date()

    if args.date > today:
        parser.error("Future request date prohibited")

    report = verify(
        requested_date=args.date,
        live=args.live,
    )

    print(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
    )


if __name__ == "__main__":
    main()
