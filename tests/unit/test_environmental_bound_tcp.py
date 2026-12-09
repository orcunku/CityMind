"""Owner gate for environmental production entry points over isolated TCP/TLS."""

import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from citymind.network import bound_transport as bound
from citymind.network.url_policy import ApprovedAddressSet, NumericEndpoint
from test_environmental_bound_integration import CASES, environment


@pytest.mark.parametrize("case", [CASES[i] for i in (0, 4, 5)], ids=lambda case: case.name)
@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
def test_environmental_production_loopback(case, address, environment, monkeypatch, tmp_path):
    hostname = httpx.URL(case.url).host
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", f"/CN={hostname}", "-addext", f"subjectAltName=DNS:{hostname}",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True, capture_output=True, timeout=15,
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    sni = []
    server_context.set_servername_callback(lambda _, name, __: sni.append(name))
    monkeypatch.setattr(bound, "_trust_context", lambda: ssl.create_default_context(cafile=str(cert)))
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    peers, requests, remote_closed = [], [], []

    class RecordingSocket(socket.socket):
        def getpeername(self):
            peer = super().getpeername()
            peers.append(peer)
            return peer

    monkeypatch.setattr(
        bound, "_open_socket",
        lambda selected: RecordingSocket(selected, socket.SOCK_STREAM, socket.IPPROTO_TCP),
    )
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.bind((address, 0))
        listener.listen(1)
        listener.settimeout(4)
        endpoint = NumericEndpoint(family, address, listener.getsockname()[1])

        def resolve(host, port):
            assert (host, port) == (hostname, 443)
            return ()

        def approve(host, port, _):
            assert (host, port) == (hostname, 443)
            return ApprovedAddressSet(host, port, (endpoint,))

        monkeypatch.setattr(bound, "_system_addresses", resolve)
        monkeypatch.setattr(bound, "approve_bound_addresses", approve)

        def serve():
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(4)
                with server_context.wrap_socket(raw, server_side=True) as tls:
                    request = bytearray()
                    while b"\r\n\r\n" not in request:
                        data = tls.recv(1024)
                        assert data and len(request) < 8192
                        request.extend(data)
                    requests.append(bytes(request))
                    tls.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Type: {case.media}\r\n"
                        f"Content-Length: {len(case.payload)}\r\n\r\n".encode() + case.payload
                    )
                    try:
                        remote_closed.append(tls.recv(1) == b"")
                    except ConnectionResetError:
                        remote_closed.append(True)

        with ThreadPoolExecutor(max_workers=1) as executor:
            server = executor.submit(serve)
            assert case.run() is not None
            server.result(timeout=5)

    assert peers == [endpoint.sockaddr] and sni == [hostname] and remote_closed == [True]
    (request,) = requests
    assert request.startswith(b"GET " + httpx.URL(case.url).raw_path + b" HTTP/1.1\r\n")
    assert b"host: " + hostname.encode() + b"\r\n" in request.lower()
    assert b"x-request-id:" not in request.lower()
    assert (b"x-api-key:" in request.lower()) is case.keyed
    print(f"provider={case.name} peer={peers[0]} sni={sni[0]} host={hostname} closed={remote_closed[0]}")
