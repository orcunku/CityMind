"""Offline Barcelona query and network security tests."""

from datetime import date, datetime
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from environmental_wire_support import install_wire, public_records

from citymind.audit.metadata import sanitize_audit_metadata

from citymind.network.access import require_provider_access

from citymind.network.barcelona_query import (
    BASE_URL,
    PROVIDER_ID,
    build_barcelona_url,
    validate_barcelona_url,
)

from citymind.network.client import SecureHTTPClient

from citymind.network.config import (
    RetryPolicy,
    get_provider_policy,
)

from citymind.network.errors import (
    NetworkRequestFailed,
    ResponseLimitExceeded,
    RetryExhausted,
    URLPolicyViolation,
)

from citymind.network.url_policy import validate_outbound_url


URL = build_barcelona_url(date(2026, 12, 3))


def test_canonical_url():

    assert validate_barcelona_url(URL) == URL
    assert validate_outbound_url(PROVIDER_ID, URL) == URL


def test_query_parameters():

    query = parse_qs(urlsplit(URL).query)

    assert query == {
        "$where": [
            "codi_ine='08019' AND "
            "data='2026-12-03T00:00:00.000'"
        ],
        "$order": [
            "codi_eoi ASC,contaminant ASC,magnitud ASC"
        ],
        "$limit": ["100"],
    }


@pytest.mark.parametrize(
    "requested_date",
    [
        date(2024, 2, 29),
        date(2026, 12, 31),
        date(2026, 1, 1),
    ],
)
def test_valid_calendar_dates(requested_date):

    url = build_barcelona_url(requested_date)

    assert validate_barcelona_url(url) == url


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        True,
        20261203,
        "2026-12-03",
        datetime(2026, 12, 3),
        [],
        {},
    ],
)
def test_invalid_date_type(invalid):

    with pytest.raises(URLPolicyViolation):
        build_barcelona_url(invalid)


@pytest.mark.parametrize(
    "url",
    [
        BASE_URL,
        URL.replace("08019", "28079"),
        URL.replace("08019", "8019"),
        URL.replace("2026-12-03", "2026-02-30"),
        URL.replace("%24limit=100", "%24limit=1000"),
        URL.replace("%24limit=100", "%24limit=0"),
        URL + "&%24limit=100",
        URL + "&%24offset=100",
        URL + "&%24select=*",
        URL + "&%24where=1%3D1",
        URL + "&",
        URL + "#fragment",
        URL.replace("https://", "http://"),
        URL.replace("tasf-thgu.json", "other.json"),
        URL.replace("tasf-thgu.json", "tasf-thgu.csv"),
        URL.replace(
            "analisi.transparenciacatalunya.cat",
            "example.com",
        ),
        URL.replace(
            "analisi.transparenciacatalunya.cat",
            "analisi.transparenciacatalunya.cat:443",
        ),
        URL.replace(
            "analisi.transparenciacatalunya.cat",
            "user@analisi.transparenciacatalunya.cat",
        ),
        URL.replace("ASC", "DESC"),
        URL.replace("+", "%20"),
        URL.replace("%24where", "$where"),
        URL.replace("AND", "OR"),
        URL.replace("%2708019%27", "%271%27"),
        URL + "\n",
    ],
)
def test_modified_queries_rejected(url):

    with pytest.raises(URLPolicyViolation):
        validate_barcelona_url(url)

    with pytest.raises(URLPolicyViolation):
        validate_outbound_url(PROVIDER_ID, url)


def test_provider_access_remains_blocked():

    with pytest.raises(URLPolicyViolation):
        require_provider_access(PROVIDER_ID)


def test_access_denied_before_dns_or_transport():

    with (
        patch(
            "citymind.audit.instrumentation.record_audit_event",
            return_value=True,
        ),
        patch(
            "citymind.network.bound_transport._system_addresses"
        ) as dns,
        patch(
            "citymind.network.client.acquire_request_slot"
        ) as slot,
        SecureHTTPClient(PROVIDER_ID) as client,
        patch("citymind.network.client.make_bound_client") as stream,
    ):

        with pytest.raises(URLPolicyViolation):
            client.get(URL)

        dns.assert_not_called()
        slot.assert_not_called()
        stream.assert_not_called()


def test_private_transport_access_blocked():

    with SecureHTTPClient(PROVIDER_ID) as client:

        with patch("citymind.network.client.make_bound_client") as stream:

            with pytest.raises(URLPolicyViolation):
                client._get_bounded_municipal_response(
                    URL, 20.0
                )

            stream.assert_not_called()


def test_rate_limit_policy():

    policy = get_provider_policy(PROVIDER_ID)

    assert policy.requests_per_minute == 1
    assert policy.max_wait_seconds == 1.0


def test_default_zero_retries():

    with SecureHTTPClient(PROVIDER_ID) as client:

        assert client._retry_policy.max_retries == 0


@pytest.mark.parametrize("retries", [1, 2, 5])
def test_nonzero_retries_rejected(retries):

    with pytest.raises(ValueError):

        SecureHTTPClient(
            PROVIDER_ID,
            retry_policy=RetryPolicy(
                max_retries=retries
            ),
        )


def test_audit_provider_metadata():

    assert sanitize_audit_metadata({
        "provider": PROVIDER_ID,
        "raw_payload": "synthetic",
        "api_key": "synthetic-secret",
    }) == {
        "provider": PROVIDER_ID,
    }


@pytest.fixture
def mock_client(monkeypatch):

    calls = []

    with (
        patch(
            "citymind.audit.instrumentation.record_audit_event",
            return_value=True,
        ),
        patch(
            "citymind.network.client.require_provider_access"
        ),
        patch(
            "citymind.network.bound_transport._system_addresses",
            return_value=public_records(),
        ) as dns,
        patch(
            "citymind.network.client.acquire_request_slot"
        ) as slot,
        SecureHTTPClient(PROVIDER_ID) as client,
    ):

        def install(factory):

            def handler(request):

                calls.append(request)

                assert request.method == "GET"
                assert str(request.url) == URL

                assert request.headers[
                    "Accept-Encoding"
                ] == "identity"

                return factory(request)

            install_wire(monkeypatch, handler, resolve=False)

            return client, calls, dns, slot

        yield install


def test_mocked_json_response(mock_client):

    payload = b'[]'

    client, calls, _, _ = mock_client(
        lambda request: httpx.Response(
            200,
            headers={
                "Content-Type": "application/json",
            },
            stream=httpx.ByteStream(payload),
        )
    )

    response = client.get(URL)

    try:
        assert response.content == payload
    finally:
        response.close()

    assert len(calls) == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"params": {}},
        {"params": {"$limit": 999}},
        {"headers": {}},
        {"headers": {"Host": "example.com"}},
        {"headers": {"Authorization": "secret"}},
    ],
)
def test_request_overrides_rejected(
    mock_client, kwargs
):

    client, calls, dns, slot = mock_client(
        lambda request: httpx.Response(200)
    )

    with pytest.raises(URLPolicyViolation):
        client.get(URL, **kwargs)

    assert calls == []
    dns.assert_not_called()
    slot.assert_not_called()


def test_modified_query_rejected_before_dns(mock_client):

    client, calls, dns, slot = mock_client(
        lambda request: httpx.Response(200)
    )

    with pytest.raises(URLPolicyViolation):
        client.get(URL + "&%24offset=100")

    assert calls == []
    dns.assert_not_called()
    slot.assert_not_called()


def test_private_method_validates_query(mock_client):

    client, calls, _, _ = mock_client(
        lambda request: httpx.Response(200)
    )

    with pytest.raises(URLPolicyViolation):

        client._get_bounded_municipal_response(
            URL + "&%24offset=100",
            20.0,
        )

    assert calls == []


def test_oversized_response_rejected(mock_client):

    client, calls, _, _ = mock_client(
        lambda request: httpx.Response(
            200,
            stream=httpx.ByteStream(
                b"x" * (256 * 1024 + 1)
            ),
        )
    )

    with pytest.raises(ResponseLimitExceeded):
        client.get(URL)

    assert len(calls) == 1


def test_oversized_declared_length(mock_client):

    client, calls, _, _ = mock_client(
        lambda request: httpx.Response(
            200,
            headers={
                "Content-Length": str(256 * 1024 + 1)
            },
            stream=httpx.ByteStream(b"[]"),
        )
    )

    with pytest.raises(ResponseLimitExceeded):
        client.get(URL)

    assert len(calls) == 1


@pytest.mark.parametrize(
    "encoding", ["gzip", "br", "deflate", "zstd"]
)
def test_compression_rejected(mock_client, encoding):

    client, calls, _, _ = mock_client(
        lambda request: httpx.Response(
            200,
            headers={"Content-Encoding": encoding},
            stream=httpx.ByteStream(b"invalid"),
        )
    )

    with pytest.raises(NetworkRequestFailed):
        client.get(URL)

    assert len(calls) == 1


@pytest.mark.parametrize(
    "status", [301, 302, 307, 308]
)
def test_redirects_rejected(mock_client, status):

    client, calls, _, _ = mock_client(
        lambda request: httpx.Response(
            status,
            headers={
                "Location": "https://example.com"
            },
            stream=httpx.ByteStream(b"redirect"),
        )
    )

    with pytest.raises(NetworkRequestFailed):
        client.get(URL)

    assert len(calls) == 1


@pytest.mark.parametrize(
    "status", [429, 500, 502, 503, 504]
)
def test_retryable_status_not_retried(
    mock_client, status
):

    client, calls, _, _ = mock_client(
        lambda request: httpx.Response(
            status,
            headers={"Retry-After": "60"},
            stream=httpx.ByteStream(b"error"),
        )
    )

    with pytest.raises(RetryExhausted):
        client.get(URL)

    assert len(calls) == 1
