from datetime import date, datetime, timedelta, timezone

import httpx
import pytest

from environmental_wire_support import install_wire

from citymind.network import client as network_client

from citymind.ingestion.izmir_municipality import (
    IzmirDataError,
    fetch_observations,
)

from citymind.ingestion.izmir_pipeline import (
    ingest_izmir_observations,
)


REQUESTED_DATE = date(2026, 12, 4)

EXPECTED_URL = (
    "https://openapi.izmir.bel.tr"
    "/api/ibb/cevre/havadegerleri/2026-12-04"
)


def record(**changes):

    return {
        "OlcumTarihi": "2026-12-03T00:00:00",
        "BolgeId": 6,
        "BolgeAdi": "Çiğli",
        "OlcumDegeri": "11",
        "GazId": 1,
        "GazAdi": "PM10",
        **changes,
    }


@pytest.fixture
def mock_http(monkeypatch):

    requests = []

    monkeypatch.setattr(
        network_client,
        "acquire_request_slot",
        lambda provider: None,
    )

    def install(response_factory):

        def handler(request):

            requests.append(request)

            assert request.method == "GET"
            assert str(request.url) == EXPECTED_URL

            assert (
                request.headers["Accept-Encoding"]
                == "identity"
            )

            response = response_factory(request)

            return httpx.Response(
                status_code=response.status_code,
                headers=response.headers,
                stream=httpx.ByteStream(
                    response.content
                ),
                request=request,
            )

        install_wire(monkeypatch, handler)

        return requests

    return install


def test_complete_http_pipeline(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            json=[record()],
        )
    )

    before = datetime.now(timezone.utc)

    result = ingest_izmir_observations(
        REQUESTED_DATE
    )

    after = datetime.now(timezone.utc)

    assert len(calls) == 1
    assert result.quality.status == "clean"
    assert result.quality.valid_count == 1
    assert result.live_alert_candidates == ()

    observation = result.batch.observations[0]

    assert observation.source_url == EXPECTED_URL
    assert observation.value == 11.0

    assert (
        before
        <= observation.retrieved_at
        <= after
    )

    assert observation.measured_at is None


def test_http_record_error_isolation(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            json=[record(), None, {}],
        )
    )

    result = ingest_izmir_observations(
        REQUESTED_DATE
    )

    assert len(calls) == 1
    assert result.quality.valid_count == 1
    assert result.quality.rejected_count == 2
    assert result.quality.status == "degraded"


def test_legacy_strict_validation(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            json=[record(), None],
        )
    )

    with pytest.raises(IzmirDataError):
        fetch_observations(REQUESTED_DATE)

    assert len(calls) == 1


def test_http_duplicate_detection(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            json=[record(), record()],
        )
    )

    result = ingest_izmir_observations(
        REQUESTED_DATE
    )

    assert len(calls) == 1
    assert result.quality.valid_count == 1
    assert result.quality.duplicate_count == 1


def test_http_conflict_exclusion(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            json=[
                record(),
                record(OlcumDegeri="25"),
            ],
        )
    )

    result = ingest_izmir_observations(
        REQUESTED_DATE
    )

    assert len(calls) == 1
    assert result.quality.conflict_count == 2
    assert result.historical_candidates == ()
    assert result.live_alert_candidates == ()


def test_http_empty_response(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            json=[],
        )
    )

    result = ingest_izmir_observations(
        REQUESTED_DATE
    )

    assert len(calls) == 1
    assert result.quality.status == "empty"


@pytest.mark.parametrize(
    "payload",
    [None, {}, "invalid"],
)
def test_invalid_json_envelope(mock_http, payload):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            content=(
                __import__("json")
                .dumps(payload)
                .encode()
            ),
            headers={
                "Content-Type": "application/json"
            },
        )
    )

    with pytest.raises(IzmirDataError):
        ingest_izmir_observations(REQUESTED_DATE)

    assert len(calls) == 1


def test_invalid_json_body(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            content=b'{"invalid":',
            headers={
                "Content-Type": "application/json"
            },
        )
    )

    with pytest.raises(IzmirDataError):
        ingest_izmir_observations(REQUESTED_DATE)

    assert len(calls) == 1


def test_invalid_content_type(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            content=b"[]",
            headers={
                "Content-Type": "text/html"
            },
        )
    )

    with pytest.raises(IzmirDataError):
        ingest_izmir_observations(REQUESTED_DATE)

    assert len(calls) == 1


def test_oversized_record_count(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            json=[None] * 1001,
        )
    )

    with pytest.raises(IzmirDataError):
        ingest_izmir_observations(REQUESTED_DATE)

    assert len(calls) == 1


def test_invalid_date_before_http(mock_http):

    calls = mock_http(
        lambda request: httpx.Response(
            200,
            json=[],
        )
    )

    with pytest.raises(IzmirDataError):
        ingest_izmir_observations("invalid")

    assert calls == []


@pytest.mark.parametrize(
    "payload",
    [
        b'[{"GazId": 1, "GazId": 2}]',
        b'[{"BolgeId": 6, "BolgeId": 7}]',
        b'[{"OlcumDegeri": "11", "OlcumDegeri": "999"}]',
        b'[{"GazId": 1, "GazId": 1}]',
        b'[{"extra": {"a": 1, "a": 2}}]',
        br'[{"a": 1, "\u0061": 2}]',
    ],
)
def test_http_duplicate_json_keys_rejected(
    mock_http, payload
):
    from citymind.ingestion.izmir_municipality import (
        IzmirDataError,
        fetch_observation_batch,
    )

    mock_http(
        lambda request: httpx.Response(
            200,
            headers={
                "Content-Type": "application/json",
            },
            content=payload,
        )
    )

    with pytest.raises(
        IzmirDataError,
        match="Invalid JSON response",
    ):
        fetch_observation_batch(
            date(2026, 12, 4)
        )
