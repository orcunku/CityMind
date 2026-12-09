"""Vienna municipal network security regression tests."""

from unittest.mock import patch

import httpx
import pytest

from environmental_wire_support import install_wire, public_records

from citymind.audit.metadata import (
    sanitize_audit_metadata,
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
from citymind.network.url_policy import (
    validate_outbound_url,
)


PROVIDER = "vienna_municipality"

URL = (
    "https://www.wien.gv.at"
    "/ma22-lgb/umweltgut/lumesakt-v2.csv"
)


def test_exact_url_allowed():
    assert validate_outbound_url(PROVIDER, URL) == URL


@pytest.mark.parametrize(
    "url",
    [
        URL.replace("https://", "http://"),
        URL + "?",
        URL + "?limit=10",
        URL + "#fragment",
        URL + "/",
        URL + ".bak",
        URL.replace("www.wien.gv.at", "example.com"),
        URL.replace("www.wien.gv.at", "wien.gv.at"),
        URL.replace("www.wien.gv.at", "www.wien.gv.at:8443"),
        URL.replace("www.wien.gv.at", "www.wien.gv.at:443"),
        URL.replace("www.wien.gv.at", "user@www.wien.gv.at"),
        URL.replace("www.wien.gv.at", "www.wien.gv.at.evil.com"),
        URL.replace("/umweltgut/", "/../umweltgut/"),
        URL.replace("/umweltgut/", "/%2e%2e/"),
        URL.replace("/umweltgut/", "//umweltgut/"),
        URL.replace("lumesakt", "other"),
        URL + "\n",
    ],
)
def test_unapproved_url_rejected(url):
    with pytest.raises(URLPolicyViolation):
        validate_outbound_url(PROVIDER, url)


def test_vienna_rate_policy():
    policy = get_provider_policy(PROVIDER)

    assert policy.requests_per_minute == 1
    assert policy.max_wait_seconds == 1.0


def test_vienna_default_zero_retries():
    with SecureHTTPClient(PROVIDER) as client:
        assert client._retry_policy.max_retries == 0


@pytest.mark.parametrize("retries", [1, 2, 5])
def test_nonzero_retry_policy_rejected(retries):
    with pytest.raises(ValueError):
        SecureHTTPClient(
            PROVIDER,
            retry_policy=RetryPolicy(
                max_retries=retries
            ),
        )


def test_vienna_audit_provider():
    assert sanitize_audit_metadata({
        "provider": PROVIDER,
        "api_key": "synthetic-secret",
    }) == {
        "provider": PROVIDER,
    }


@pytest.mark.parametrize(
    "kwargs",
    [
        {"params": {}},
        {"params": {"date": "2026-12-04"}},
        {"headers": {}},
        {"headers": {"Host": "example.com"}},
        {"headers": {"Authorization": "synthetic-secret"}},
    ],
)
def test_request_overrides_rejected(kwargs):
    with (
        patch(
            "citymind.audit.instrumentation.record_audit_event",
            return_value=True,
        ),
        patch(
            "citymind.network.bound_transport._system_addresses",
        ) as dns,
        patch(
            "citymind.network.client.acquire_request_slot",
        ) as slot,
        SecureHTTPClient(PROVIDER) as client,
    ):
        with pytest.raises(URLPolicyViolation):
            client.get(URL, **kwargs)

        dns.assert_not_called()
        slot.assert_not_called()


@pytest.fixture
def mock_client(monkeypatch):
    with patch(
        "citymind.network.client.require_provider_access"
    ):
        yield from _mock_client(monkeypatch)


def _mock_client(monkeypatch):
    calls = []

    with (
        patch(
            "citymind.audit.instrumentation.record_audit_event",
            return_value=True,
        ),
        patch(
            "citymind.network.bound_transport._system_addresses",
            return_value=public_records(),
        ),
        patch(
            "citymind.network.client.acquire_request_slot",
        ),
        SecureHTTPClient(PROVIDER) as client,
    ):
        def install(factory):

            def handler(request):
                calls.append(request)

                assert request.method == "GET"
                assert str(request.url) == URL
                assert request.headers["Accept-Encoding"] == (
                    "identity"
                )

                return factory(request)

            install_wire(monkeypatch, handler, resolve=False)

            return client, calls

        yield install


def test_bounded_csv_response(mock_client):

    payload = b"station;PM10\nTEST;12,5\n"

    client, calls = mock_client(
        lambda request: httpx.Response(
            200,
            headers={"Content-Type": "text/csv"},
            stream=httpx.ByteStream(payload),
        )
    )

    response = client.get(URL)

    try:
        assert response.content == payload
    finally:
        response.close()

    assert len(calls) == 1


def test_oversized_declared_response(mock_client):

    client, calls = mock_client(
        lambda request: httpx.Response(
            200,
            headers={
                "Content-Length": str(256 * 1024 + 1),
            },
            stream=httpx.ByteStream(b"test"),
        )
    )

    with pytest.raises(ResponseLimitExceeded):
        client.get(URL)

    assert len(calls) == 1


def test_oversized_stream_response(mock_client):

    client, calls = mock_client(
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


def test_compressed_response_rejected(mock_client):

    client, calls = mock_client(
        lambda request: httpx.Response(
            200,
            headers={"Content-Encoding": "gzip"},
            stream=httpx.ByteStream(b"invalid-compressed-data"),
        )
    )

    with pytest.raises(NetworkRequestFailed):
        client.get(URL)

    assert len(calls) == 1


@pytest.mark.parametrize(
    "status_code",
    [301, 302, 303, 307, 308],
)
def test_redirects_not_followed(mock_client, status_code):

    client, calls = mock_client(
        lambda request: httpx.Response(
            status_code,
            headers={"Location": "https://example.com"},
            stream=httpx.ByteStream(b"redirect"),
        )
    )

    with pytest.raises(NetworkRequestFailed):
        client.get(URL)

    assert len(calls) == 1


@pytest.mark.parametrize(
    "status_code",
    [429, 500, 502, 503, 504],
)
def test_retryable_status_not_retried(
    mock_client, status_code
):

    client, calls = mock_client(
        lambda request: httpx.Response(
            status_code,
            headers={"Retry-After": "60"},
            stream=httpx.ByteStream(b"error"),
        )
    )

    with pytest.raises(RetryExhausted):
        client.get(URL)

    assert len(calls) == 1
