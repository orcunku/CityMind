"""Version 1 public input and reply codecs for keyed investigations."""

import json
import re
from datetime import datetime, timezone
from hashlib import sha256
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    model_validator,
)

from citymind.api.schemas import PM25Measurement
from citymind.investigation.records import InvestigationRecord
from citymind.investigation.state import (
    EvidenceGap,
    InvestigationStatus,
    SourceName,
    StopReason,
)

MAX_RESPONSE_BYTES = 262144
MAX_PLAN_BYTES = 524288
FAILURES = {
    "invalid_idempotency_key": (400, "Invalid Idempotency-Key header"),
    "idempotency_conflict": (
        409,
        "Idempotency key already used for a different request",
    ),
    "idempotency_in_progress": (409, "Investigation is in progress"),
    "idempotency_pending": (503, "Investigation outcome is pending"),
    "idempotency_unavailable": (503, "Idempotency storage unavailable"),
}


class KeyedFailure(Exception):
    def __init__(self, code: str):
        self.code = code


def http_failure(error: KeyedFailure) -> HTTPException:
    status, message = FAILURES[error.code]
    headers = {"Retry-After": "1"} if error.code == "idempotency_in_progress" else None
    return HTTPException(
        status, detail={"code": error.code, "message": message}, headers=headers
    )


def parse_idempotency_key(headers) -> bytes | None:
    values = [value for name, value in headers if name.lower() == b"idempotency-key"]
    if not values:
        return None
    if len(values) != 1 or re.fullmatch(rb"[A-Za-z0-9._~-]{16,128}", values[0]) is None:
        raise KeyedFailure("invalid_idempotency_key")
    return sha256(b"citymind:idempotency-key:v1\0" + values[0]).digest()


def json_bytes(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


class InvalidKeyedMeasurement(ValueError):
    """The measured instant cannot be represented in the keyed UTC format."""


def fingerprint_measurement(
    measurement: PM25Measurement,
) -> tuple[bytes, PM25Measurement]:
    try:
        measured_at = measurement.measured_at.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise InvalidKeyedMeasurement("Invalid measurement timestamp") from None
    value = measurement.value or 0.0
    canonical = json_bytes(
        {
            "measured_at_utc": measured_at.isoformat(timespec="microseconds").replace(
                "+00:00", "Z"
            ),
            "pm25_binary64": value.hex(),
        }
    )
    return (
        sha256(b"citymind:investigation-pm25:v1\0" + canonical).digest(),
        PM25Measurement(value=value, measured_at=measured_at),
    )


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


# Keep the existing HTTP graph's ISO timestamp spelling in the public body.
PublicTimestamp = Annotated[
    AwareDatetime, PlainSerializer(lambda value: value.isoformat(), when_used="json")
]


class _Quality(_Model):
    tool_name: Literal["measurement_quality"]
    data_status: Literal["fresh", "stale"]
    is_fresh: bool
    eligible_for_live_evaluation: bool
    measured_at: PublicTimestamp
    age_hours: float


class _Facts(_Model):
    pollutant: Literal["pm25"]
    value: float = Field(ge=0)
    unit: Literal["µg/m³"]
    severity: Literal["normal", "review", "high"]
    data_status: Literal["fresh", "stale"]


class _Analysis(_Facts):
    is_anomaly: bool
    eligible_for_live_alert: bool
    reason: Literal[
        "Historical measurement: live alert blocked",
        "PM2.5 classified as normal",
        "PM2.5 classified as review",
        "PM2.5 classified as high",
    ]


class _Weather(_Model):
    location: Literal["Izmir, Turkiye"]
    temperature_c: float = Field(ge=-100, le=70)
    humidity_percent: float = Field(ge=0, le=100)
    wind_speed_kmh: float = Field(ge=0, le=500)


class _History(_Model):
    station_id: Literal[2946]
    sensor_id: Literal[2078778]
    pollutant: Literal["pm25"]
    unit: Literal["µg/m³"]
    value: float = Field(ge=0, le=10000)


class _Evidence(_Model):
    evidence_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    observed_at: PublicTimestamp


class _WeatherEvidence(_Evidence):
    source: Literal["Open-Meteo"]
    kind: Literal["modeled_weather"]
    payload: _Weather


class _HistoryEvidence(_Evidence):
    source: Literal["OpenAQ"]
    kind: Literal["historical_measurements"]
    payload: _History


Evidence = Annotated[_WeatherEvidence | _HistoryEvidence, Field(discriminator="kind")]
Decision = Literal[
    "historical_analysis_only", "no_action_required", "insufficient_evidence"
]


class _Stop(_Model):
    status: Literal["insufficient"]
    rounds: int = Field(ge=0, le=3)
    stop_reason: StopReason
    attempted_sources: list[SourceName] = Field(max_length=2)
    remaining_gaps: list[EvidenceGap] = Field(max_length=3)
    evidence: list[Evidence] = Field(max_length=10)


class _Report(_Facts):
    decision: Decision
    live_alert_created: Literal[False]
    message: Literal[
        "Historical data: no live alert permitted.",
        "Measurement evaluated; further checks may be needed.",
        "Additional evidence is required. No autonomous action was authorized.",
    ]
    investigation: _Stop | None = None


class _Result(_Model):
    coordination_status: Literal["assigned", "rejected"]
    monitoring_status: Literal["measurement_received"] | None = None
    quality_result: _Quality | None = None
    analysis: _Analysis | None = None
    decision: Decision | None = None
    report: _Report | None = None
    investigation_status: InvestigationStatus | None = None
    investigation_round: int | None = Field(default=None, ge=0, le=3)
    investigation_gaps: list[EvidenceGap] | None = Field(default=None, max_length=3)
    investigation_stop_reason: StopReason | None = None
    investigation_attempted_sources: list[SourceName] | None = Field(
        default=None, max_length=2
    )
    investigation_evidence: list[Evidence] | None = Field(default=None, max_length=10)
    memory_status: Literal["saved"] | None = None
    incident_id: int | None = Field(default=None, ge=1, le=2**63 - 1)


PUBLIC_FIELDS = tuple(_Result.model_fields)


class PublicReply(_Model):
    execution_mode: Literal["offline"]
    measurement_origin: Literal["user_supplied"]
    llm_enabled: Literal[False]
    live_alert_created: Literal[False]
    result: _Result
    history_status: Literal["saved", "not_applicable"]
    history_id: str | None = Field(default=None, pattern=r"^[a-f0-9-]{36}$")

    @model_validator(mode="after")
    def check_authority(self):
        result = self.result
        if result.coordination_status == "rejected":
            if (
                result.model_fields_set != {"coordination_status"}
                or self.history_status != "not_applicable"
            ):
                raise ValueError("Invalid rejected result")
        elif not all(
            (result.analysis, result.quality_result, result.report, result.decision)
        ):
            raise ValueError("Incomplete investigation result")
        elif (
            result.report.decision != result.decision
            or result.report.value != result.analysis.value
            or result.report.severity != result.analysis.severity
            or result.report.data_status != result.analysis.data_status
            or result.quality_result.data_status != result.analysis.data_status
        ):
            raise ValueError("Inconsistent report decision")
        if self.history_status == "saved":
            stop = result.report.investigation if result.report else None
            if (
                not self.history_id
                or result.decision != "insufficient_evidence"
                or result.incident_id is not None
                or result.memory_status is not None
                or not stop
                or "independent_measurement" not in stop.remaining_gaps
                or stop.stop_reason
                not in {
                    "round_limit_reached",
                    "evidence_limit_reached",
                    "no_additional_source",
                }
                or result.investigation_gaps != stop.remaining_gaps
                or result.investigation_evidence != stop.evidence
                or result.investigation_status != stop.status
                or result.investigation_stop_reason != stop.stop_reason
                or result.investigation_round != stop.rounds
                or result.investigation_attempted_sources != stop.attempted_sources
            ):
                raise ValueError("Invalid history result")
        elif (
            self.history_id is not None
            or result.decision == "insufficient_evidence"
            or (
                result.coordination_status == "assigned"
                and (
                    result.incident_id is None
                    or result.memory_status != "saved"
                    or result.report.investigation is not None
                )
            )
        ):
            raise ValueError("Invalid incident result")
        return self


def decode_reply(payload: bytes) -> PublicReply:
    if not 0 < len(payload) <= MAX_RESPONSE_BYTES:
        raise ValueError("Invalid reply size")
    # Canonical re-encoding rejects duplicate keys, alternate JSON and non-finite values.
    if json_bytes(json.loads(payload)) != payload:
        raise ValueError("Invalid reply encoding")
    return PublicReply.model_validate_json(payload)


class IncidentInput(_Facts):
    measured_at: AwareDatetime
    decision: Literal["historical_analysis_only", "no_action_required"]


class Plan(_Model):
    destination: Literal["incident", "history", "none"]
    reply: PublicReply
    incident: IncidentInput | None = None
    history: InvestigationRecord | None = None

    @model_validator(mode="after")
    def validate_plan(self):
        result = self.reply.result
        if self.destination == "incident":
            facts = self.incident
            if (
                facts is None
                or self.history is not None
                or result.incident_id != 1
                or self.reply.history_status != "not_applicable"
                or result.coordination_status != "assigned"
                or (
                    facts.value,
                    facts.severity,
                    facts.data_status,
                    facts.decision,
                    facts.measured_at,
                )
                != (
                    result.analysis.value,
                    result.analysis.severity,
                    result.analysis.data_status,
                    result.decision,
                    result.quality_result.measured_at,
                )
            ):
                raise ValueError("Invalid incident plan")
        elif self.destination == "history":
            record = self.history
            if (
                record is None
                or self.incident is not None
                or self.reply.history_status != "saved"
                or self.reply.history_id != str(record.investigation_id)
                or record.measurement_origin != "user_supplied"
                or record.incident_id is not None
                or record.status != "insufficient"
                or record.decision != result.decision
                or "independent_measurement" not in record.remaining_gaps
                or record.remaining_gaps != tuple(result.investigation_gaps)
                or (
                    record.measurement_value,
                    record.severity,
                    record.data_status,
                    record.measured_at,
                )
                != (
                    result.analysis.value,
                    result.analysis.severity,
                    result.analysis.data_status,
                    result.quality_result.measured_at,
                )
            ):
                raise ValueError("Invalid history plan")
            from citymind.investigation.records import snapshot_evidence

            expected_evidence = tuple(
                snapshot_evidence(item.model_dump(mode="json"))
                for item in result.investigation_evidence
            )
            if (
                record.evidence != expected_evidence
                or record.rounds != result.investigation_round
                or record.stop_reason != result.investigation_stop_reason
                or record.attempted_sources
                != tuple(result.investigation_attempted_sources)
            ):
                raise ValueError("Invalid history provenance")
        elif (
            self.incident is not None
            or self.history is not None
            or result.coordination_status != "rejected"
        ):
            raise ValueError("Invalid no-row plan")
        return self

    def reply_bytes(self, result_ref=None) -> bytes:
        body = self.reply.model_dump(mode="json", exclude_unset=True)
        if self.destination == "incident":
            body["result"]["incident_id"] = int(result_ref)
        payload = json_bytes(body)
        decode_reply(payload)
        return payload


def encode_plan(plan: Plan) -> bytes:
    payload = json_bytes(plan.model_dump(mode="json", exclude_unset=True))
    decode_plan(payload)
    return payload


def decode_plan(payload: bytes) -> Plan:
    if (
        not 0 < len(payload) <= MAX_PLAN_BYTES
        or json_bytes(json.loads(payload)) != payload
    ):
        raise ValueError("Invalid plan encoding")
    plan = Plan.model_validate_json(payload)
    # Reserve room for the largest native ID before any result is inserted.
    plan.reply_bytes(2**63 - 1 if plan.destination == "incident" else None)
    return plan
