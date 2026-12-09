"""Environmental production entry points exercised through the real bound transport."""

import json
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from citymind.ingestion import barcelona_xvpca, izmir_municipality, openaq, openaq_measurements
from citymind.ingestion import vienna_municipality, weather
from citymind.network import bound_transport as bound, client as network
from citymind.network.barcelona_query import build_barcelona_url
from citymind.network.errors import (
    NetworkRequestFailed, ResponseLimitExceeded, RetryDelayExceeded, URLPolicyViolation,
)
from citymind.runtime import budget
from citymind.runtime.config import RuntimeLimits
from citymind.runtime.context import active_runtime, create_runtime_context
from citymind.runtime.errors import RuntimeDeadlineExceeded
from environmental_wire_support import PUBLIC_ADDRESS, WireSocket, install_wire, public_records
from test_vienna_municipality import synthetic_csv

DAY = date(2026, 12, 4)
JSON = "application/json"
KEY = "provider-credential-canary"

IZMIR = [{"OlcumTarihi": "2026-12-03T00:00:00", "BolgeId": 6, "BolgeAdi": "Çiğli",
          "OlcumDegeri": "11", "GazId": 1, "GazAdi": "PM10"}]
WEATHER = {
    "latitude": 38.4237, "longitude": 27.1428, "generationtime_ms": 0.125,
    "utc_offset_seconds": 0, "timezone": "UTC", "timezone_abbreviation": "UTC", "elevation": 12.5,
    "current_units": {"time": "iso8601", "interval": "seconds", "temperature_2m": "°C",
                      "relative_humidity_2m": "%", "wind_speed_10m": "km/h"},
    "current": {"time": "2026-12-04T10:00", "interval": 900, "temperature_2m": -2.75,
                "relative_humidity_2m": 84.5, "wind_speed_10m": 14.25},
}
MEASUREMENTS = {
    "meta": {"name": "openaq-api", "website": "https://openaq.org", "page": 1,
             "limit": 10, "found": 999999},
    "results": [
        {"value": 41.125 + index, "flagInfo": {"hasFlags": False},
         "parameter": {"id": 2, "name": "pm25", "units": "µg/m³"},
         "period": {"label": "hour", "interval": "01:00:00",
                    "datetimeFrom": {"utc": "2026-12-04T08:00:00Z",
                                     "local": "2026-12-04T11:00:00+03:00"},
                    "datetimeTo": {"utc": "2026-12-04T09:00:00Z",
                                   "local": "2026-12-04T12:00:00+03:00"}},
         "coordinates": {"latitude": 38.4237, "longitude": 27.1428},
         "summary": {"min": 39.125, "max": 44.25, "avg": 41.125},
         "coverage": {"expectedCount": 60, "observedCount": 59, "percentComplete": 98.33}}
        for index in range(10)
    ],
}
STATIONS = {
    "meta": {"name": "openaq-api", "website": "https://openaq.org", "page": 1,
             "limit": 100, "found": 100000},
    "results": [
        {"id": index + 100000, "name": f"İzmir Çiğli hava kalitesi ölçüm istasyonu {index:03d}",
         "locality": "İzmir", "timezone": "Europe/Istanbul",
         "country": {"id": 225, "code": "TR", "name": "Türkiye"},
         "owner": {"id": 9, "name": "İzmir Büyükşehir Belediyesi"},
         "provider": {"id": 9, "name": "Türkiye Air Quality Monitoring Network"},
         "licenses": [{"id": 1, "name": "CC BY 4.0", "attribution": "İzmir Büyükşehir Belediyesi",
                       "url": "https://creativecommons.org/licenses/by/4.0/"}],
         "coordinates": {"latitude": 38.4237, "longitude": 27.1428},
         "datetimeFirst": {"utc": "2020-08-03T17:00:00Z", "local": "2020-08-03T20:00:00+03:00"},
         "datetimeLast": {"utc": "2026-12-04T08:00:00Z", "local": "2026-12-04T11:00:00+03:00"},
         "sensors": [
             {"id": index * 100 + j, "name": f"{pollutant} µg/m³",
              "parameter": {"id": j, "name": pollutant, "units": "µg/m³", "displayName": pollutant}}
             for j, pollutant in enumerate(
                 ("pm25", "pm10", "no", "no2", "nox", "so2", "co", "o3", "pm1", "bc"), 1
             )
         ],
         "instruments": [{"id": 1, "name": "Municipal reference instrument"}]}
        for index in range(100)
    ],
}


def json_bytes(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Case:
    name: str
    run: object
    url: str
    payload: bytes
    media: str
    limit: int
    keyed: bool = False


CASES = (
    Case("izmir", lambda: izmir_municipality.fetch_observation_batch(DAY),
         "https://openapi.izmir.bel.tr/api/ibb/cevre/havadegerleri/2026-12-04",
         json_bytes(IZMIR), JSON, 256 * 1024),
    Case("vienna", vienna_municipality._fetch_vienna_once, vienna_municipality.SOURCE_URL,
         synthetic_csv(), "text/csv", 256 * 1024),
    Case("barcelona", lambda: barcelona_xvpca._fetch_barcelona_once(DAY),
         build_barcelona_url(DAY), b"[]", JSON, 256 * 1024),
    Case("stations", openaq.discover_izmir_stations,
         "https://api.openaq.org/v3/locations?coordinates=38.4237%2C27.1428&radius=25000&limit=100&page=1",
         json_bytes(STATIONS), JSON, 256 * 1024, True),
    Case("measurements", openaq_measurements.fetch_pm25_measurements,
         "https://api.openaq.org/v3/sensors/2078778/measurements?limit=10&page=1",
         json_bytes(MEASUREMENTS), JSON, 32 * 1024, True),
    Case("weather", weather.fetch_izmir_weather,
         "https://api.open-meteo.com/v1/forecast?latitude=38.4237&longitude=27.1428&"
         "current=temperature_2m%2Crelative_humidity_2m%2Cwind_speed_10m&timezone=UTC",
         json_bytes(WEATHER), JSON, 8 * 1024),
)


@pytest.fixture
def environment(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENAQ_API_KEY", KEY)
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setattr(network, "acquire_request_slot", Mock())
    # The internal Vienna and Barcelona fetch paths are tested without
    # changing either public ingestion gate or the default approved set.
    for module in (network, vienna_municipality, barcelona_xvpca):
        monkeypatch.setattr(module, "require_provider_access", lambda _: None)


def reply(case, payload=None):
    return httpx.Response(200, headers={"Content-Type": case.media},
                          content=case.payload if payload is None else payload)


def verify_wire(case, request):
    assert request.method == "GET"
    assert str(request.url) == case.url
    assert request.headers["Host"] == httpx.URL(case.url).host
    assert request.headers["Accept-Encoding"] == "identity"
    assert request.headers.get("X-API-Key") == (KEY if case.keyed else None)
    assert "x-request-id" not in request.headers


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_production_provider_bound_call(case, environment, monkeypatch, capsys, caplog):
    def handler(request):
        verify_wire(case, request)
        return reply(case)

    sockets = install_wire(monkeypatch, handler)
    approved = Mock(return_value=public_records())
    monkeypatch.setattr(bound, "_system_addresses", approved)
    from citymind.observability.request import active_request_id
    token = active_request_id.set("internal-id-canary")
    try:
        result = case.run()
    finally:
        active_request_id.reset(token)
    assert result is not None
    if case.name == "stations":
        assert result == STATIONS["results"]
    elif case.name == "measurements":
        assert result["data"] == MEASUREMENTS
    elif case.name == "weather":
        assert result["data"] == WEATHER and result["data_type"] == "modeled_weather"
    (wire,) = sockets
    assert wire.peer == (PUBLIC_ADDRESS, 443) and wire.sni == httpx.URL(case.url).host and wire.closed
    approved.assert_called_once_with(httpx.URL(case.url).host, 443)
    assert KEY not in caplog.text + capsys.readouterr().out


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
@pytest.mark.parametrize("attack", ["private_dns", "redirect", "size", "encoding", "deadline"])
def test_failed_production_provider_has_no_fallback(case, attack, environment, monkeypatch, caplog):
    def handler(request):
        verify_wire(case, request)
        if attack == "redirect":
            return httpx.Response(302, headers={"Location": "https://else.example/private"})
        if attack == "encoding":
            return httpx.Response(200, content=b"payload-canary", headers={"Content-Encoding": "gzip"})
        if attack == "size":
            return httpx.Response(200, headers={"Content-Type": case.media},
                                  stream=httpx.ByteStream(b"x" * (case.limit + 1)))
        return reply(case)

    sockets = install_wire(monkeypatch, handler)
    error = {
        "private_dns": URLPolicyViolation, "redirect": NetworkRequestFailed,
        "size": ResponseLimitExceeded, "encoding": NetworkRequestFailed, "deadline": RuntimeDeadlineExceeded,
    }[attack]
    monkeypatch.setattr(
        network, "wait_before_retry",
        Mock(side_effect=AssertionError("a security rejection must not retry")),
    )
    token = None
    if attack == "private_dns":
        monkeypatch.setattr(bound, "_system_addresses", lambda *_: public_records("127.0.0.1"))
    if attack == "deadline":
        clock = SimpleNamespace(now=0.0)
        monkeypatch.setattr(budget, "time", SimpleNamespace(monotonic=lambda: clock.now))
        monkeypatch.setattr(bound, "monotonic", lambda: clock.now)
        token = active_runtime.set(create_runtime_context(
            RuntimeLimits(max_runtime_seconds=2, tool_timeout_seconds=1),
        ))
        recv = WireSocket.recv

        def late_read(sock, size):
            data = recv(sock, size)
            clock.now += 3
            return data

        monkeypatch.setattr(WireSocket, "recv", late_read)

    try:
        with pytest.raises(error) as failure:
            case.run()
    finally:
        if token is not None:
            active_runtime.reset(token)
    assert len(sockets) == (0 if attack == "private_dns" else 1)
    assert all(wire.closed for wire in sockets)
    logs = caplog.text + "".join(traceback.format_exception(failure.value))
    assert all(secret not in logs for secret in (KEY, case.url, "else.example", "payload-canary"))


@pytest.mark.parametrize("case", CASES[-3:], ids=lambda case: case.name)
def test_new_provider_caps_exact_and_plus_one(case, environment, monkeypatch):
    padded = case.payload + b" " * (case.limit - len(case.payload))
    payloads = iter((padded, padded + b" "))
    sockets = install_wire(monkeypatch, lambda request: reply(case, next(payloads)))
    assert case.run() is not None
    with pytest.raises(ResponseLimitExceeded):
        case.run()
    assert len(sockets) == 2 and all(wire.closed for wire in sockets)


@pytest.mark.parametrize("change", ["wrong_endpoint", "unknown", "repeat", "raw_port", "raw_case",
                                    "raw_query", "bool_page", "other_sensor", "wrong_auth"])
def test_raw_endpoint_and_query_confusion_fail_before_dns(change, environment, monkeypatch):
    dns = Mock(side_effect=AssertionError("unexpected DNS"))
    monkeypatch.setattr(bound, "_system_addresses", dns)
    url = f"{openaq_measurements.API_URL}/sensors/{openaq_measurements.SENSOR_ID}/measurements"
    params = {"limit": 10, "page": 1}
    headers = {"X-API-Key": KEY}
    if change == "wrong_endpoint":
        url += "/extra"
    elif change == "unknown":
        params["coordinates"] = "38.4237,27.1428"
    elif change == "repeat":
        params = [("limit", 10), ("page", 1), ("page", 2)]
    elif change == "raw_port":
        url = url.replace("api.openaq.org", "api.openaq.org:443")
    elif change == "raw_case":
        url = url.replace("api.openaq.org", "API.openaq.org")
    elif change == "raw_query":
        url += "?page=1"
    elif change == "bool_page":
        params["page"] = True
    elif change == "other_sensor":
        url = url.replace("2078778", "2078779")
    else:
        headers["Host"] = "else.example"

    with network.SecureHTTPClient("openaq") as client, pytest.raises(URLPolicyViolation):
        client.get(url, params=params, headers=headers)
    dns.assert_not_called()


def test_retry_reads_only_bounded_retry_after_and_reauthorizes(environment, monkeypatch):
    case = CASES[-1]
    dns = Mock(return_value=public_records())
    monkeypatch.setattr(bound, "_system_addresses", dns)
    wait = Mock()
    monkeypatch.setattr(network, "wait_before_retry", wait)
    responses = iter([
        httpx.Response(429, headers={"Retry-After": "1", "Set-Cookie": "private"}, content=b"private"),
        httpx.Response(503, headers={"Retry-After": "invalid-private"}, content=b"private"),
        reply(case),
    ])
    sockets = install_wire(monkeypatch, lambda _: next(responses), resolve=False)
    assert case.run()["source"] == "Open-Meteo"
    assert len(sockets) == dns.call_count == 3 and all(wire.closed for wire in sockets)
    assert [call.kwargs["retry_after"] for call in wait.call_args_list] == ["1", None]
    assert len({call.kwargs["deadline_at"] for call in wait.call_args_list}) == 1


def test_pagination_urls_never_followed(environment, monkeypatch):
    body = {**STATIONS, "meta": {**STATIONS["meta"], "next": "https://else.example/second"}}
    sockets = install_wire(monkeypatch, lambda _: reply(CASES[3], json_bytes(body)))
    assert openaq.discover_izmir_stations() == STATIONS["results"]
    assert len(sockets) == 1


def test_retry_delay_cannot_cross_local_attempt_envelope(environment, monkeypatch):
    sockets = install_wire(
        monkeypatch, lambda _: httpx.Response(429, headers={"Retry-After": "9"}),
    )
    with network.SecureHTTPClient("open_meteo", timeout=3) as client:
        with pytest.raises(RetryDelayExceeded):
            client.get(weather.API_URL, params={
                "latitude": weather.IZMIR_LAT, "longitude": weather.IZMIR_LON,
                "current": "temperature_2m,relative_humidity_2m,wind_speed_10m", "timezone": "UTC",
            })
    assert len(sockets) == 1 and sockets[0].closed


def test_parser_failure_keeps_response_private_and_socket_closed(environment, monkeypatch):
    sockets = install_wire(
        monkeypatch, lambda _: httpx.Response(
            200, headers={"Content-Type": JSON}, content=b'{"current": provider-private-body',
        ),
    )
    with pytest.raises(ValueError, match="^Invalid environmental JSON response$") as exc:
        weather.fetch_izmir_weather()
    assert len(sockets) == 1 and sockets[0].closed
    assert "provider-private-body" not in "".join(traceback.format_exception(exc.value))


def test_concurrent_credentials_are_isolated(environment, monkeypatch):
    cases = {httpx.URL(case.url).host: case for case in (CASES[3], CASES[-1])}

    def handler(request):
        case = cases[request.url.host]
        verify_wire(case, request)
        return reply(case)

    sockets = install_wire(monkeypatch, handler)
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(case.run) for case in cases.values()]
        assert all(future.result(timeout=3) is not None for future in futures)
    assert len(sockets) == 2 and all(wire.closed for wire in sockets)


def test_closed_wrapper_cannot_reopen_transport(environment, monkeypatch):
    factory = Mock()
    monkeypatch.setattr(network, "make_bound_client", factory)
    with network.SecureHTTPClient("izmir_municipality") as client:
        pass
    with pytest.raises(NetworkRequestFailed):
        client.get(CASES[0].url)
    factory.assert_not_called()
