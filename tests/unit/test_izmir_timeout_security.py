"""Offline timeout, retry and redirect security tests."""

import httpx
import pytest

from environmental_wire_support import install_wire

from citymind.network.client import SecureHTTPClient
from citymind.network.errors import (
    NetworkRequestFailed,
    RetryExhausted,
)


PROVIDER = "izmir_municipality"

URL = (
    "https://openapi.izmir.bel.tr"
    "/api/ibb/cevre/havadegerleri/2026-12-03"
)


@pytest.fixture
def mock_network(monkeypatch):

    slots = []

    monkeypatch.setattr(
        "citymind.network.client.acquire_request_slot",
        lambda provider: slots.append(provider),
    )

    def forbidden_retry(*args, **kwargs):
        pytest.fail("Retry waiting must never occur")

    monkeypatch.setattr(
        "citymind.network.client.wait_before_retry",
        forbidden_retry,
    )

    return slots


def install_transport(monkeypatch, handler):
    def factory(policy, limits, *, total_timeout, **_):
        return httpx.Client(
            transport=httpx.MockTransport(handler),
            timeout=total_timeout,
            trust_env=False,
            follow_redirects=False,
        )

    monkeypatch.setattr("citymind.network.client.make_bound_client", factory)


@pytest.mark.parametrize(
    "exception_type,expected_error",
    [
        (httpx.ConnectTimeout, RetryExhausted),
        (httpx.ReadTimeout, RetryExhausted),
        (httpx.WriteTimeout, NetworkRequestFailed),
        (httpx.PoolTimeout, NetworkRequestFailed),
        (httpx.ConnectError, NetworkRequestFailed),
        (httpx.ReadError, NetworkRequestFailed),
        (httpx.RemoteProtocolError, NetworkRequestFailed),
    ],
)
def test_transport_failure_never_retries(
    mock_network, monkeypatch,
    exception_type,
    expected_error,
):
    calls = []

    def handler(request):
        calls.append(request)

        raise exception_type(
            "Synthetic transport failure",
            request=request,
        )

    with SecureHTTPClient(PROVIDER) as client:
        install_transport(monkeypatch, handler)

        with pytest.raises(expected_error):
            client.get(URL)

    assert len(calls) == 1
    assert mock_network == [PROVIDER]


@pytest.mark.parametrize(
    "status",
    [429, 503],
)
def test_retry_after_never_triggers_retry(
    mock_network, monkeypatch, status
):
    calls = []

    def handler(request):
        calls.append(request)

        return httpx.Response(
            status,
            headers={"Retry-After": "3600"},
            content=b"",
        )

    with SecureHTTPClient(PROVIDER) as client:
        install_transport(monkeypatch, handler)

        with pytest.raises(RetryExhausted):
            client.get(URL)

    assert len(calls) == 1
    assert mock_network == [PROVIDER]


@pytest.mark.parametrize(
    "status",
    [301, 302, 303, 307, 308],
)
def test_redirect_never_followed(
    mock_network, monkeypatch, status
):
    calls = []

    def handler(request):
        calls.append(request)

        return httpx.Response(
            status,
            headers={
                "Location": "http://169.254.169.254/"
            },
            content=b"",
        )

    with SecureHTTPClient(PROVIDER) as client:
        install_wire(monkeypatch, handler)

        with pytest.raises(NetworkRequestFailed):
            client.get(URL)

    assert len(calls) == 1
    assert str(calls[0].url) == URL
    assert mock_network == [PROVIDER]


def test_configured_timeout_forwarded(mock_network, monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)

        timeouts = request.extensions["timeout"]

        assert timeouts["connect"] == 7.0
        assert timeouts["read"] == 7.0
        assert timeouts["write"] == 7.0
        assert timeouts["pool"] == 7.0

        return httpx.Response(
            200,
            headers={
                "Content-Type": "application/json"
            },
            stream=httpx.ByteStream(b"[]"),
        )

    with SecureHTTPClient(
        PROVIDER,
        timeout=7.0,
    ) as client:
        install_transport(monkeypatch, handler)

        response = client.get(URL)

        try:
            assert response.json() == []
        finally:
            response.close()

    assert len(calls) == 1
    assert mock_network == [PROVIDER]
