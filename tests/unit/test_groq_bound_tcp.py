"""Owner gate for the actual Groq SDK over isolated TCP/TLS."""

import json
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from citymind.llm.errors import LLMConnectionError
from citymind.llm.groq_provider import GroqProvider
from citymind.network import bound_transport as bound
from citymind.network.url_policy import ApprovedAddressSet, NumericEndpoint
from test_groq_bound_transport import EVIDENCE, HOST, KEY, MODEL, OUTPUT, PROMPT, RESULT, TARGET, config, rate_slot


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
@pytest.mark.parametrize("trust", ["valid", "wrong-host", "untrusted"])
def test_groq_real_tcp_tls(monkeypatch, tmp_path, rate_slot, address, trust):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_host = "wrong.example" if trust == "wrong-host" else HOST
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", f"/CN={cert_host}", "-addext", f"subjectAltName=DNS:{cert_host}",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True, capture_output=True, timeout=15,
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    sni = []
    server_context.set_servername_callback(lambda _, name, __: sni.append(name))
    if trust != "untrusted":
        monkeypatch.setattr(bound, "_trust_context", lambda: ssl.create_default_context(cafile=str(cert)))
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    peers, opened = [], []

    class RecordingSocket(socket.socket):
        def getpeername(self):
            peer = super().getpeername()
            peers.append(peer)
            return peer

    def open_socket(selected):
        sock = RecordingSocket(selected, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        opened.append(sock)
        return sock

    monkeypatch.setattr(bound, "_open_socket", open_socket)
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.bind((address, 0))
        listener.listen(1)
        listener.settimeout(4)
        endpoint = NumericEndpoint(family, address, listener.getsockname()[1])

        def resolve(host, port):
            assert (host, port) == (HOST, 443)
            return ()

        def approve(host, port, _):
            assert (host, port) == (HOST, 443)
            return ApprovedAddressSet(host, port, (endpoint,))

        monkeypatch.setattr(bound, "_system_addresses", resolve)
        monkeypatch.setattr(bound, "approve_bound_addresses", approve)

        def serve():
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(4)
                try:
                    tls = server_context.wrap_socket(raw, server_side=True)
                except ssl.SSLError:
                    assert trust != "valid"
                    return b"", b"", True
                with tls, tls.makefile("rb") as reader:
                    head = reader.readline(8192)
                    fields = {}
                    for _ in range(32):
                        line = reader.readline(8192)
                        if line == b"\r\n":
                            break
                        name, value = line.split(b":", 1)
                        fields[name.lower()] = value.strip()
                    body = reader.read(int(fields[b"content-length"]))
                    assert fields[b"host"] == HOST.encode()
                    assert fields[b"authorization"] == ("Bearer " + KEY).encode()
                    assert b"x-request-id" not in fields
                    payload = json.dumps(RESULT).encode()
                    tls.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload
                    )
                    try:
                        closed = reader.read(1) == b""
                    except ConnectionResetError:
                        closed = True
                    return head, body, closed

        with ThreadPoolExecutor(max_workers=1) as executor:
            server = executor.submit(serve)
            with GroqProvider(config()) as provider:
                if trust == "valid":
                    assert provider.generate(PROMPT, system_prompt=EVIDENCE) == OUTPUT
                else:
                    with pytest.raises(LLMConnectionError):
                        provider.generate(PROMPT)
            head, body, closed = server.result(timeout=5)

    assert peers == [endpoint.sockaddr] and sni == [HOST]
    assert len(opened) == 1 and opened[0].fileno() == -1 and closed
    if trust == "valid":
        assert head == f"POST {TARGET} HTTP/1.1\r\n".encode()
        parsed = json.loads(body)
        assert parsed["model"] == MODEL and parsed["stream"] is False
        assert parsed["messages"] == [{"role": "system", "content": EVIDENCE},
                                      {"role": "user", "content": PROMPT}]
    else:
        assert head == body == b""
    print(f"trust={trust} peer={peers[0]} sni={sni[0]} http_bytes={len(head)+len(body)} closed={closed}")
