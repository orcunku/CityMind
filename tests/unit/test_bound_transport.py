import gzip
import socket
import ssl
import traceback
from types import SimpleNamespace

import httpx
import pytest

from citymind.network import bound_transport as bound
from citymind.runtime import budget
from citymind.runtime.config import RuntimeLimits
from citymind.runtime.context import active_runtime, create_runtime_context
from citymind.runtime.errors import RuntimeDeadlineExceeded


HOST = "bound.example"
ADDR = "8.8.8.8"
URL = f"https://{HOST}/fixture?q=1"
POLICY = bound.DestinationPolicy(HOST, "GET", "/fixture?q=1", frozenset({b"authorization"}))
GOOD = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


class FakeSocket:
    def __init__(self, chunks=(), *, peer=None, connect_error=None, on_io=None):
        self.family = socket.AF_INET
        self.chunks = list(chunks)
        self.peer = peer
        self.connect_error = connect_error
        self.on_io = on_io or (lambda _: None)
        self.timeouts = []
        self.endpoints = []
        self.sent = bytearray()
        self.closed = False

    def settimeout(self, value):
        self.timeouts.append(value)

    def connect(self, address):
        self.endpoints.append(address)
        self.on_io("connect")
        if self.connect_error:
            raise self.connect_error

    def getpeername(self):
        if isinstance(self.peer, Exception):
            raise self.peer
        return self.peer if self.peer is not None else self.endpoints[-1]

    def selected_alpn_protocol(self):
        return "http/1.1"

    def sendall(self, data):
        self.sent.extend(data)
        self.on_io("write")

    def recv(self, size):
        self.on_io("read")
        if not self.chunks:
            return b""
        chunk = self.chunks.pop(0)
        if len(chunk) > size:
            self.chunks.insert(0, chunk[size:])
        return chunk[:size]

    def close(self):
        self.closed = True


class FakeTLS:
    check_hostname = True
    verify_mode = ssl.CERT_REQUIRED

    def __init__(self):
        self.names = []

    def set_alpn_protocols(self, protocols):
        assert protocols == ["http/1.1"]

    def wrap_socket(self, sock, *, server_hostname):
        self.names.append(server_hostname)
        sock.on_io("tls")
        return sock


def install(monkeypatch, sockets, *, answers=(ADDR,)):
    looked_up = []
    opened = []
    tls = FakeTLS()

    def resolver(hostname, port):
        looked_up.append((hostname, port))
        addresses = answers if len(looked_up) == 1 else ("127.0.0.1",)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))
                for ip in addresses]

    def socket_factory(family):
        sock = sockets[len(opened)]
        assert family == sock.family
        opened.append(sock)
        return sock

    monkeypatch.setattr(bound, "_system_addresses", resolver)
    monkeypatch.setattr(bound, "_open_socket", socket_factory)
    monkeypatch.setattr(bound, "_trust_context", lambda: tls)
    return looked_up, opened, tls


def client(*, body_limit=32, header_limit=512, seconds=5):
    return bound.make_bound_client(
        POLICY, bound.ResponseLimits(body_limit, header_limit), total_timeout=seconds,
    )


@pytest.mark.parametrize("url", [
    "https://BOUND.example/fixture?q=1", "https://bound.example:443/fixture?q=1",
    "https://bound.example./fixture?q=1", "https://bound.example/fixture?q=1#",
    "https://user@bound.example/fixture?q=1", "https://8.8.8.8/fixture?q=1",
    "https://%62ound.example/fixture?q=1", "https://bound.example/fixture?q=2",
])
def test_raw_url_gate_rejects_inputs_httpx_could_normalize(url):
    with pytest.raises(bound.BoundTransportError, match="destination_denied"):
        POLICY.validate_raw_url(url)
    assert POLICY.validate_raw_url(URL) is None


@pytest.mark.parametrize("method,url,headers,extensions", [
    ("GET", "http://bound.example/fixture?q=1", {}, {}),
    ("GET", "https://bound.example:444/fixture?q=1", {}, {}),
    ("GET", "https://127.0.0.1/fixture?q=1", {}, {}),
    ("GET", "https://bound.example/fixture?q=2", {}, {}),
    ("GET", "https://user@bound.example/fixture?q=1", {}, {}),
    ("GET", URL + "#visible", {}, {}),
    ("CONNECT", URL, {}, {}), ("POST", URL, {}, {}),
    ("GET", URL, {"Host": "else.example"}, {}),
    ("GET", URL, [("Host", HOST), ("Host", HOST)], {}),
    ("GET", URL, {"Upgrade": "websocket"}, {}),
    ("GET", URL, {"Connection": "upgrade"}, {}),
    ("GET", URL, {"Proxy-Authorization": "secret-canary"}, {}),
    ("GET", URL, {"X-Request-ID": "internal"}, {}),
    ("GET", URL, {}, {"sni_hostname": "else.example"}),
    ("GET", URL, {}, {"trace": object()}),
])
def test_normalized_destination_rejected_before_dns(monkeypatch, method, url, headers, extensions):
    lookups, opened, _ = install(monkeypatch, [])
    with client() as http, pytest.raises(bound.BoundTransportError, match="destination_denied"):
        http.request(method, url, headers=headers, extensions=extensions)
    assert not lookups and not opened


def test_bound_dial_preserves_authority_and_ignores_proxy_env(monkeypatch):
    sock = FakeSocket([GOOD])
    looked_up, opened, tls = install(monkeypatch, [sock])
    for name in ("HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:5")
    with client() as http:
        request = http.build_request("GET", URL, headers={"Authorization": "Bearer canary"})
        response = http.send(request)
    assert looked_up == [(HOST, 443)] and opened == [sock]
    assert sock.endpoints == [(ADDR, 443)] and tls.names == [HOST]
    assert b"host: bound.example\r\n" in sock.sent
    assert b"accept-encoding: identity\r\n" in sock.sent
    assert b"authorization: Bearer canary\r\n" in sock.sent
    assert request.url == URL and response.content == b"ok" and sock.closed


def test_post_preserves_materialized_body_and_authentication(monkeypatch):
    sock = FakeSocket([GOOD])
    install(monkeypatch, [sock])
    policy = bound.DestinationPolicy(
        HOST, "POST", "/fixture?q=1", frozenset({b"authorization", b"content-type"}), 32,
    )
    with bound.make_bound_client(policy, bound.ResponseLimits(32), total_timeout=5) as http:
        response = http.post(URL, json={"fixture": 42}, headers={"Authorization": "Bearer local"})
    assert response.content == b"ok"
    assert sock.sent.startswith(b"POST /fixture?q=1 HTTP/1.1\r\n")
    assert b"authorization: Bearer local\r\n" in sock.sent
    assert sock.sent.endswith(b'{"fixture":42}')


@pytest.mark.parametrize("peer", [("1.1.1.1", 443), (ADDR, 444), ("::ffff:8.8.8.8", 443),
                                  OSError("secret-canary"), ()])
def test_peer_failure_is_closed_before_tls_or_request(monkeypatch, peer):
    sock = FakeSocket([GOOD], peer=peer)
    _, opened, tls = install(monkeypatch, [sock], answers=(ADDR, "1.1.1.1"))
    with client() as http, pytest.raises(httpx.ConnectError, match="^peer_mismatch$") as exc:
        http.get(URL)
    assert exc.value.__suppress_context__
    assert "secret-canary" not in "".join(traceback.format_exception(exc.value))
    assert opened == [sock] and not tls.names and not sock.sent and sock.closed


def test_bounded_numeric_failover_and_no_hostname_lookup(monkeypatch):
    sockets = [FakeSocket(connect_error=OSError("private failure")) for _ in range(3)]
    looked_up, opened, tls = install(monkeypatch, sockets, answers=(ADDR, "1.1.1.1", "9.9.9.9", "8.8.4.4"))
    with client() as http, pytest.raises(httpx.ConnectError, match="^network_failed$"):
        http.get(URL)
    assert looked_up == [(HOST, 443)] and not tls.names and len(opened) == 3
    assert [sock.endpoints[0][0] for sock in sockets] == [ADDR, "1.1.1.1", "9.9.9.9"]
    assert all(sock.closed and not sock.sent for sock in sockets)


def test_later_approved_address_can_connect(monkeypatch):
    first = FakeSocket(connect_error=OSError("private failure"))
    second = FakeSocket([GOOD])
    looked_up, _, tls = install(monkeypatch, [first, second], answers=(ADDR, "1.1.1.1"))
    with client() as http:
        assert http.get(URL).content == b"ok"
    assert looked_up == [(HOST, 443)]
    assert first.endpoints == [(ADDR, 443)] and second.endpoints == [("1.1.1.1", 443)]
    assert first.closed and second.closed and tls.names == [HOST]


def test_transport_does_not_idle_reuse_and_rechecks_new_resolution(monkeypatch):
    sock = FakeSocket([GOOD])
    looked_up, opened, _ = install(monkeypatch, [sock])
    with client() as http:
        assert http.get(URL).content == b"ok"
        with pytest.raises(bound.BoundTransportError, match="destination_denied"):
            http.get(URL)
    assert looked_up == [(HOST, 443)] * 2 and opened == [sock] and sock.closed


@pytest.mark.parametrize("wire, code", [
    (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok", "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nX-Test: value\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
     "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nok", "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok", "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 33\r\n\r\n", "size_limit"),
    (b"HTTP/1.1 503 Unavailable\r\nContent-Length: 33\r\n\r\n", "size_limit"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nx", "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nok", "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n", "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n", "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n", "invalid_framing"),
    (b"HTTP/1.1 200 OK\r\nX-Oversized: " + b"a" * 512, "size_limit"),
    (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + gzip.compress(b"a" * 5000, mtime=0),
     "invalid_encoding"),
    (b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 33, "size_limit"),
    (b"HTTP/1.1 103 Early Hints\r\n\r\n" + GOOD, "invalid_framing"),
])
def test_bad_framing_size_and_encoding_close_socket(monkeypatch, wire, code):
    sock = FakeSocket([wire])
    install(monkeypatch, [sock])
    with client() as http, pytest.raises(bound.BoundTransportError, match=f"^{code}$"):
        http.get(URL)
    assert sock.closed


def test_missing_content_length_and_partial_close(monkeypatch):
    sock = FakeSocket([b"HTTP/1.1 200 OK\r\n\r\n", b"first", b"second"])
    other = FakeSocket([b"HTTP/1.1 200 OK\r\n\r\n", b"ok"])
    install(monkeypatch, [sock])
    with client() as http, http.stream("GET", URL) as response:
        assert next(response.iter_raw()) == b"first"
        response.close()
    assert sock.closed and sock.chunks == [b"second"]
    install(monkeypatch, [other])
    with client() as http:
        assert http.get(URL).content == b"ok"
    assert other.closed


def test_overlimit_chunk_is_never_delivered(monkeypatch):
    sock = FakeSocket([
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"2\r\nok\r\n", b"4\r\nstop\r\n", b"0\r\n\r\n",
    ])
    install(monkeypatch, [sock])
    with client(body_limit=4) as http, http.stream("GET", URL) as response:
        chunks = response.iter_raw()
        assert next(chunks) == b"ok"
        with pytest.raises(bound.BoundTransportError, match="size_limit"):
            next(chunks)
    assert sock.closed and sock.chunks == [b"0\r\n\r\n"]


def test_redirect_does_not_forward_credentials(monkeypatch):
    sock = FakeSocket([b"HTTP/1.1 302 Found\r\nLocation: https://else.example/secret\r\n\r\n"])
    looked_up, _, _ = install(monkeypatch, [sock])
    with client() as http, pytest.raises(bound.BoundTransportError, match="^destination_denied$"):
        http.get(URL, headers={"Authorization": "Bearer secret"}, follow_redirects=True)
    assert looked_up == [(HOST, 443)] and sock.closed


def test_error_body_and_headers_are_not_exposed_or_drained(monkeypatch):
    sock = FakeSocket([
        b"HTTP/1.1 503 Service Unavailable\r\nSet-Cookie: private\r\n\r\n",
        b"sensitive error response",
    ])
    install(monkeypatch, [sock])
    with client() as http:
        response = http.get(URL)
    assert response.status_code == 503 and response.content == b""
    assert "set-cookie" not in response.headers and sock.closed
    assert sock.chunks == [b"sensitive error response"]


@pytest.mark.parametrize("resolver_error", [None, OSError("private resolver canary")])
def test_expired_dns_never_reaches_dial(monkeypatch, resolver_error):
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(bound, "monotonic", lambda: clock.now)

    def resolver(*_):
        clock.now = 6.0
        if resolver_error:
            raise resolver_error
        return []

    _, opened, _ = install(monkeypatch, [])
    monkeypatch.setattr(bound, "_system_addresses", resolver)
    with client() as http, pytest.raises(httpx.ConnectTimeout, match="^timeout$") as exc:
        http.get(URL)
    assert not opened
    assert "private resolver canary" not in "".join(traceback.format_exception(exc.value))


def test_tcp_failover_checks_absolute_deadline(monkeypatch):
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(bound, "monotonic", lambda: clock.now)
    sock = FakeSocket(connect_error=OSError(), on_io=lambda _: setattr(clock, "now", 5))
    _, sockets, _ = install(monkeypatch, [sock], answers=(ADDR, "1.1.1.1"))
    with client() as http, pytest.raises(httpx.ConnectTimeout):
        http.get(URL)
    assert sockets == [sock] and sock.closed


@pytest.mark.parametrize("stage", ["headers", "body", "tls"])
def test_io_rechecks_remaining_deadline_and_discards_late_result(monkeypatch, stage):
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(bound, "monotonic", lambda: clock.now)

    def tick(operation):
        if operation == "tls" and stage == "tls":
            clock.now += 6
        if operation == "read":
            clock.now += 2

    wires = {
        "headers": [b"HTTP/1.1 ", b"200 OK\r\n", b"\r\n"],
        "body": [b"HTTP/1.1 200 OK\r\n\r\n", b"o", b"k"],
        "tls": [GOOD],
    }
    sock = FakeSocket(wires[stage], on_io=tick)
    install(monkeypatch, [sock])
    expected = httpx.ConnectTimeout if stage == "tls" else httpx.ReadTimeout
    with client() as http, pytest.raises(expected, match="^timeout$"):
        http.get(URL)
    assert sock.closed
    if stage != "tls":
        assert sock.timeouts[-3:] == [5, 3, 1]


def test_parent_budget_remains_authoritative(monkeypatch):
    clock = SimpleNamespace(now=10.0)
    monkeypatch.setattr(bound, "monotonic", lambda: clock.now)
    monkeypatch.setattr(budget, "time", SimpleNamespace(monotonic=lambda: clock.now))
    context = create_runtime_context(RuntimeLimits(max_runtime_seconds=1, tool_timeout_seconds=1))

    def expire(operation):
        if operation == "read":
            clock.now += 1

    sock = FakeSocket([GOOD], on_io=expire)
    install(monkeypatch, [sock])
    token = active_runtime.set(context)
    try:
        with client() as http, pytest.raises(RuntimeDeadlineExceeded):
            http.get(URL)
        assert active_runtime.get() is context and sock.closed
        with pytest.raises(RuntimeDeadlineExceeded):
            context.budget.ensure_active()
    finally:
        active_runtime.reset(token)


def test_tls_context_requires_hostname_verification(monkeypatch):
    sock = FakeSocket([GOOD])
    _, _, tls = install(monkeypatch, [sock])
    tls.check_hostname = False
    with client() as http, pytest.raises(httpx.ConnectError, match="^tls_failed$"):
        http.get(URL)
    assert not tls.names and not sock.sent and sock.closed


@pytest.mark.parametrize("logger,level", [("httpx", "INFO"), ("httpcore.http11", "DEBUG")])
def test_unsafe_library_logging_fails_before_network(monkeypatch, caplog, logger, level):
    lookups, opened, _ = install(monkeypatch, [])
    with caplog.at_level(level, logger=logger), client() as http:
        with pytest.raises(bound.BoundTransportError, match="^unsafe_logging$"):
            http.get(URL, headers={"Authorization": "Bearer credential-canary"})
    assert not lookups and not opened and "credential-canary" not in caplog.text
