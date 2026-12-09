"""In-process environmental wire fixtures using the real bound HTTP stack."""

import socket
import ssl

import httpx

from citymind.network import bound_transport as bound


PUBLIC_ADDRESS = "8.8.8.8"


def public_records(address=PUBLIC_ADDRESS):
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 443))]


class WireSocket:
    family = socket.AF_INET

    def __init__(self, handler):
        self.handler = handler
        self.request_bytes = bytearray()
        self.pending = b""
        self.response = None
        self.closed = False
        self.peer = None
        self.sni = None

    def settimeout(self, timeout):
        assert timeout > 0

    def connect(self, address):
        self.peer = address

    def getpeername(self):
        return self.peer

    def sendall(self, data):
        assert self.sni is not None, "HTTP bytes sent before TLS"
        self.request_bytes.extend(data)

    def recv(self, size):
        if self.response is None:
            head, body = bytes(self.request_bytes).split(b"\r\n\r\n", 1)
            line, *fields = head.split(b"\r\n")
            method, target, _ = line.split()
            headers = httpx.Headers(
                [(name, value.strip()) for name, value in (field.split(b":", 1) for field in fields)]
            )
            request = httpx.Request(
                method.decode(), f"https://{headers['host']}{target.decode()}",
                headers=headers, content=body,
            )
            self.response = self.handler(request)
            self.pending = b"HTTP/1.1 %d fixture\r\n" % self.response.status_code
            self.pending += b"".join(k + b": " + v + b"\r\n" for k, v in self.response.headers.raw)
            self.pending += b"\r\n"
            self.body = iter(self.response.stream)
        elif not self.pending:
            self.pending = next(self.body, b"")
        result, self.pending = self.pending[:size], self.pending[size:]
        return result

    def close(self):
        if not self.closed:
            self.closed = True
            if self.response is not None:
                self.response.stream.close()

    def selected_alpn_protocol(self):
        return "http/1.1"


class FixtureTLS:
    check_hostname = True
    verify_mode = ssl.CERT_REQUIRED

    def set_alpn_protocols(self, protocols):
        assert protocols == ["http/1.1"]

    def wrap_socket(self, sock, *, server_hostname):
        sock.sni = server_hostname
        return sock


def install_wire(monkeypatch, handler, *, resolve=True):
    sockets = []

    def open_socket(family):
        assert family == socket.AF_INET
        stream = WireSocket(handler)
        sockets.append(stream)
        return stream

    if resolve:
        monkeypatch.setattr(bound, "_system_addresses", lambda host, port: public_records())
    monkeypatch.setattr(bound, "_open_socket", open_socket)
    monkeypatch.setattr(bound, "_trust_context", FixtureTLS)
    return sockets
