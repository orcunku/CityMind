import httpx
import pytest

from environmental_wire_support import install_wire, public_records

from citymind.network.client import (
    SecureHTTPClient,
    IZMIR_MAX_RESPONSE_BYTES,
)
from citymind.network.errors import (
    NetworkRequestFailed,
    ResponseLimitExceeded,
    URLPolicyViolation,
)

URL = (
    "https://openapi.izmir.bel.tr"
    "/api/ibb/cevre/havadegerleri/2026-12-03"
)

LIMIT = IZMIR_MAX_RESPONSE_BYTES


class MockResponseStream(httpx.SyncByteStream):

    def __init__(self, body):
        self.body = body
        self.closed = False
        self.read_count = 0

    def __iter__(self):
        self.read_count += 1
        for offset in range(0, len(self.body), 8192):
            yield self.body[offset:offset + 8192]

    def close(self):
        self.closed = True


@pytest.fixture
def make_client(monkeypatch):

    clients = []

    def factory(body, headers=None, status=200):

        stream = MockResponseStream(body)

        def handler(request):
            assert request.headers["accept-encoding"] == "identity"

            return httpx.Response(
                status,
                headers=headers or {},
                stream=stream,
            )

        client = SecureHTTPClient("izmir_municipality")
        install_wire(monkeypatch, handler)

        clients.append(client)
        return client, stream

    yield factory

    for client in clients:
        client.close()


@pytest.mark.parametrize("size", [0, 100, LIMIT - 1, LIMIT])
def test_allowed_response_sizes(make_client, size):

    client, stream = make_client(b"x" * size)

    response = client._get_bounded_izmir_response(
        URL, 20
    )

    assert len(response.content) == size
    assert stream.closed


@pytest.mark.parametrize("size", [LIMIT + 1, LIMIT * 2])
def test_oversized_stream(make_client, size):

    client, stream = make_client(b"x" * size)

    with pytest.raises(ResponseLimitExceeded):
        client._get_bounded_izmir_response(URL, 20)

    assert stream.closed


def test_oversized_content_length(make_client):

    client, stream = make_client(
        b"",
        {"Content-Length": str(LIMIT + 1)},
    )

    with pytest.raises(ResponseLimitExceeded):
        client._get_bounded_izmir_response(URL, 20)

    assert stream.closed


@pytest.mark.parametrize("length", [
    "-1", "abc", "1.5", "10, 20", ""
])
def test_invalid_content_length(make_client, length):

    client, stream = make_client(
        b"",
        {"Content-Length": length},
    )

    with pytest.raises(NetworkRequestFailed):
        client._get_bounded_izmir_response(URL, 20)

    assert stream.closed


def test_content_length_mismatch(make_client):

    client, stream = make_client(
        b"abc",
        {"Content-Length": "10"},
    )

    with pytest.raises(NetworkRequestFailed):
        client._get_bounded_izmir_response(URL, 20)

    assert stream.closed


@pytest.mark.parametrize("encoding", [
    "gzip", "br", "deflate", "zstd"
])
def test_compressed_response_rejected(
    make_client, encoding
):

    client, stream = make_client(
        b"test",
        {"Content-Encoding": encoding},
    )

    with pytest.raises(NetworkRequestFailed):
        client._get_bounded_izmir_response(URL, 20)

    assert stream.closed


def test_valid_content_length(make_client):

    client, stream = make_client(
        b"abc",
        {"Content-Length": "3"},
    )

    response = client._get_bounded_izmir_response(
        URL, 20
    )

    assert response.content == b"abc"
    assert stream.closed


@pytest.mark.parametrize("status", [
    301, 401, 403, 429, 500, 503
])
def test_error_body_not_consumed(make_client, status):

    client, stream = make_client(
        b"x" * (LIMIT + 1),
        status=status,
    )

    if status == 301:
        with pytest.raises(NetworkRequestFailed):
            client._get_bounded_izmir_response(URL, 20)
        assert stream.read_count == 0
        assert stream.closed
        return

    response = client._get_bounded_izmir_response(URL, 20)
    assert response.status_code == status
    assert response.content == b""
    assert stream.closed


@pytest.mark.parametrize("kwargs", [
    {"params": {"limit": 100}},
    {"params": {}},
    {"headers": {"Host": "evil.com"}},
    {"headers": {"Authorization": "test"}},
    {"headers": {}},
])
def test_custom_request_options_rejected(kwargs):

    with SecureHTTPClient("izmir_municipality") as client:
        with pytest.raises(URLPolicyViolation):
            client.get(URL, **kwargs)


@pytest.mark.parametrize(
    "status,expected_error",
    [
        (301, NetworkRequestFailed),
        (401, NetworkRequestFailed),
        (403, NetworkRequestFailed),
        (429, None),
        (500, None),
        (503, None),
    ],
)
def test_public_client_never_retries(
    monkeypatch, status, expected_error
):
    from citymind.network.errors import RetryExhausted

    calls = []

    def handler(request):
        calls.append(request)

        return httpx.Response(
            status,
            stream=MockResponseStream(b"error"),
        )

    monkeypatch.setattr(
        "citymind.network.client.acquire_request_slot",
        lambda provider: None,
    )

    monkeypatch.setattr(
        "citymind.network.bound_transport._system_addresses",
        lambda hostname, port: public_records(),
    )

    with SecureHTTPClient("izmir_municipality") as client:
        install_wire(monkeypatch, handler)

        with pytest.raises(
            expected_error or RetryExhausted
        ):
            client.get(URL)

    assert len(calls) == 1


def test_public_client_response_limit(
    monkeypatch, make_client
):
    monkeypatch.setattr(
        "citymind.network.client.acquire_request_slot",
        lambda provider: None,
    )

    monkeypatch.setattr(
        "citymind.network.bound_transport._system_addresses",
        lambda hostname, port: public_records(),
    )

    client, stream = make_client(b"x" * (LIMIT + 1))

    with pytest.raises(ResponseLimitExceeded):
        client.get(URL)

    assert stream.closed


def test_public_client_valid_response(
    monkeypatch, make_client
):
    monkeypatch.setattr(
        "citymind.network.client.acquire_request_slot",
        lambda provider: None,
    )

    monkeypatch.setattr(
        "citymind.network.bound_transport._system_addresses",
        lambda hostname, port: public_records(),
    )

    client, stream = make_client(
        b"[]",
        {"Content-Type": "application/json"},
    )

    response = client.get(URL)

    assert response.status_code == 200
    assert response.json() == []
    assert stream.closed


@pytest.mark.parametrize(
    "status",
    [301, 401, 403, 429, 500, 503],
)
def test_untrusted_error_headers_removed(
    make_client, status
):
    malformed, malformed_stream = make_client(
        b"must not be read",
        headers={"Content-Length": "999999999", "Transfer-Encoding": "chunked"},
        status=status,
    )
    with pytest.raises(NetworkRequestFailed):
        malformed._get_bounded_izmir_response(URL, 20)
    assert malformed_stream.read_count == 0 and malformed_stream.closed

    client, stream = make_client(
        b"untrusted error body",
        headers={
            "Content-Encoding": "gzip",
            "Location": "https://example.com/",
            "Set-Cookie": "untrusted=value",
            "Retry-After": "60",
        },
        status=status,
    )

    if status == 301:
        with pytest.raises(NetworkRequestFailed):
            client._get_bounded_izmir_response(URL, 20)
        assert stream.read_count == 0
        assert stream.closed
        return

    response = client._get_bounded_izmir_response(URL, 20)
    assert response.status_code == status
    assert response.content == b""

    assert "content-encoding" not in response.headers
    assert "transfer-encoding" not in response.headers
    assert "location" not in response.headers
    assert "set-cookie" not in response.headers

    assert response.headers.get(
        "content-length"
    ) in (None, "0")

    assert "retry-after" not in response.headers

    assert stream.read_count == 0
    assert stream.closed


@pytest.mark.parametrize(
    "status",
    [301, 401, 403, 429, 500, 503],
)
def test_error_stream_never_iterated(
    make_client, status
):
    client, stream = make_client(
        b"x" * (LIMIT + 1),
        status=status,
    )

    if status == 301:
        with pytest.raises(NetworkRequestFailed):
            client._get_bounded_izmir_response(URL, 20)
        assert stream.read_count == 0
        assert stream.closed
        return

    response = client._get_bounded_izmir_response(URL, 20)
    assert response.status_code == status
    assert response.content == b""

    assert stream.read_count == 0
    assert stream.closed
