"""Owner gate for real TCP/TLS, with loopback approval confined to the fixture."""

import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import httpx
import pytest

from citymind.network import bound_transport as bound
from citymind.network.url_policy import ApprovedAddressSet, NumericEndpoint


HOST = "bound.example"
URL = f"https://{HOST}/fixture"


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    directory = tmp_path_factory.mktemp("bound-transport-tls")
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=wrong.example", "-addext", "subjectAltName=DNS:wrong.example",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True, capture_output=True, timeout=15,
    )
    good_cert, good_key = directory / "good.pem", directory / "good-key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
            "-keyout", str(good_key), "-out", str(good_cert),
        ],
        check=True, capture_output=True, timeout=15,
    )
    return {"wrong-name": (cert, key), "good": (good_cert, good_key)}


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
@pytest.mark.parametrize("scenario", ["valid", "wrong-name", "untrusted", "slow-header", "large-stream"])
def test_real_bound_tcp_and_tls(monkeypatch, certificate, address, scenario):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    cert, key = certificate["wrong-name" if scenario == "wrong-name" else "good"]
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    names = []
    server_context.set_servername_callback(lambda _, name, __: names.append(name))
    client_context = (
        bound._trust_context() if scenario == "untrusted"
        else ssl.create_default_context(cafile=str(cert))
    )
    client_context.set_alpn_protocols(["http/1.1"])
    monkeypatch.setattr(bound, "_trust_context", lambda: client_context)
    stopped = Event()
    peers = []
    requests = []
    sockets = []
    tls_errors = []
    remote_closed = []

    class RecordingSocket(socket.socket):
        def getpeername(self):
            peer = super().getpeername()
            peers.append(peer)
            return peer

    def open_socket(selected_family):
        sock = RecordingSocket(selected_family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        sockets.append(sock)
        return sock

    monkeypatch.setattr(bound, "_open_socket", open_socket)
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.bind((address, 0))
        listener.listen(1)
        listener.settimeout(4)
        endpoint = NumericEndpoint(family, address, listener.getsockname()[1])

        def resolve(hostname, port):
            assert (hostname, port) == (HOST, 443)
            return ()

        def approve(hostname, port, _):
            assert (hostname, port) == (HOST, 443)
            # Replace only the policy decision in this local fixture.
            return ApprovedAddressSet(hostname, port, (endpoint,))

        monkeypatch.setattr(bound, "_system_addresses", resolve)
        monkeypatch.setattr(bound, "approve_bound_addresses", approve)

        def serve():
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(4)
                try:
                    tls = server_context.wrap_socket(raw, server_side=True)
                except ssl.SSLError as exc:
                    tls_errors.append(type(exc))
                    return
                with tls:
                    request = bytearray()
                    while b"\r\n\r\n" not in request:
                        data = tls.recv(1024)
                        assert data and len(request) < 8192
                        request.extend(data)
                    requests.append(bytes(request))
                    if scenario == "slow-header":
                        tls.sendall(b"HTTP/1.1 200 OK\r\n")
                        assert stopped.wait(4)
                    elif scenario == "large-stream":
                        tls.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                                    b"2\r\nok\r\n5\r\nlarge\r\n0\r\n\r\n")
                    else:
                        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    try:
                        remote_closed.append(tls.recv(1) == b"")
                    except ConnectionResetError:
                        remote_closed.append(True)

        with ThreadPoolExecutor(max_workers=1) as executor:
            server = executor.submit(serve)
            try:
                policy = bound.DestinationPolicy(HOST, "GET", "/fixture")
                with bound.make_bound_client(policy, bound.ResponseLimits(4), total_timeout=3) as http:
                    if scenario in {"wrong-name", "untrusted"}:
                        with pytest.raises(httpx.ConnectError, match="^tls_failed$"):
                            http.get(URL)
                    elif scenario == "slow-header":
                        with pytest.raises(httpx.ReadTimeout, match="^timeout$"):
                            http.get(URL, timeout=httpx.Timeout(2, read=0.25))
                    elif scenario == "large-stream":
                        with pytest.raises(bound.BoundTransportError, match="^size_limit$"):
                            http.get(URL)
                    else:
                        assert http.get(URL).content == b"ok"
            finally:
                stopped.set()
            server.result(timeout=5)

    assert peers == [endpoint.sockaddr] and names == [HOST]
    assert all(sock.fileno() == -1 for sock in sockets)
    rejected_before_http = scenario in {"wrong-name", "untrusted"}
    if rejected_before_http:
        assert not requests and tls_errors
    else:
        assert len(requests) == 1 and not tls_errors and remote_closed == [True]
        assert b"host: bound.example\r\n" in requests[0].lower()
    print(f"scenario={scenario} peer={peers[0]} sni={names[0]} "
          f"http={bool(requests)} closed={remote_closed or bool(tls_errors)}")
