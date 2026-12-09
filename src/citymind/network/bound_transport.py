"""Synchronous, direct HTTPS transport for an explicitly authorized request.

Call validate_raw_url before constructing a request from raw text. HTTPX can
canonicalize spellings that the raw URL policy rejects.
"""

import logging
import math
import re
import socket
import ssl
from dataclasses import dataclass
from email.utils import format_datetime, parsedate_to_datetime
from time import monotonic

import certifi
import httpcore
import httpx

from citymind.network.config import RETRYABLE_STATUS_CODES
from citymind.network.errors import URLPolicyViolation
from citymind.network.url_policy import (
    approve_bound_addresses,
    canonical_endpoint,
    validate_bound_hostname,
)
from citymind.runtime.context import get_active_budget
from citymind.runtime.errors import RuntimeLimitExceeded


_READ_SIZE = 8192
_TIMEOUT_KEYS = frozenset({"connect", "read", "write", "pool"})
_HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9a-z-]+")
_DEFAULT_HEADERS = frozenset({
    b"host", b"connection", b"accept", b"accept-encoding", b"user-agent", b"content-length",
})
_FORBIDDEN_HEADERS = frozenset({
    b"upgrade", b"transfer-encoding", b"te", b"trailer", b"expect", b"x-request-id",
    b"keep-alive", b"http2-settings",
})
_FRAMING_ERROR = "invalid_framing"


class BoundTransportError(httpx.TransportError):
    """Sanitized policy or framing rejection."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class BoundConnectError(httpx.ConnectError):
    """Sanitized failure at connection establishment."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class BoundRedirectError(BoundTransportError):
    """A rejected redirect, distinguishable from a pre-dial policy failure."""


@dataclass(frozen=True, slots=True)
class DestinationPolicy:
    """One exact method and URL, plus a trusted request envelope allowlist."""

    hostname: str
    method: str
    target: str
    allowed_headers: frozenset[bytes] = frozenset()
    max_request_bytes: int = 0

    def __post_init__(self):
        validate_bound_hostname(self.hostname)
        if (
            self.method not in {"GET", "POST"}
            or type(self.target) is not str
            or not self.target.startswith("/")
            or self.target.startswith("//")
            or not self.target.isascii()
            or any(ord(char) <= 32 or ord(char) == 127 for char in self.target)
            or "#" in self.target
            or "\\" in self.target
            or type(self.max_request_bytes) is not int
            or self.max_request_bytes < 0
            or type(self.allowed_headers) is not frozenset
            or any(type(name) is not bytes or _HEADER_NAME.fullmatch(name) is None
                   for name in self.allowed_headers)
        ):
            raise ValueError("Invalid trusted destination policy")
        if httpx.URL(self.url).raw_path != self.target.encode("ascii"):
            raise ValueError("Invalid trusted request target")

    @property
    def url(self) -> str:
        return f"https://{self.hostname}{self.target}"

    def validate_raw_url(self, url: str) -> None:
        if type(url) is not str or url != self.url:
            raise BoundTransportError("destination_denied")


@dataclass(frozen=True, slots=True)
class ResponseLimits:
    max_body_bytes: int
    max_header_bytes: int = 16 * 1024
    preserve_retry_after: bool = False

    def __post_init__(self):
        if (
            type(self.max_body_bytes) is not int or self.max_body_bytes < 0
            or type(self.max_header_bytes) is not int or not 1 <= self.max_header_bytes <= 64 * 1024
            or type(self.preserve_retry_after) is not bool
        ):
            raise ValueError("Invalid trusted response limits")


MUNICIPAL_RESPONSE_LIMITS = ResponseLimits(256 * 1024)


def _timeout_value(value):
    return type(value) in (float, int) and math.isfinite(value) and value > 0


def _decimal_length(value: bytes) -> int:
    if re.fullmatch(rb"(?:0|[1-9][0-9]{0,18})", value) is None:
        raise BoundTransportError(_FRAMING_ERROR)
    return int(value)


def _request_parts(policy, request):
    url = request.url
    if (
        request.method != policy.method
        or url.raw_scheme != b"https" or url.raw_host != policy.hostname.encode("ascii")
        or url.port is not None or url.userinfo or url.fragment
        or url.raw_path != policy.target.encode("ascii")
        or set(request.extensions) - {"timeout"}
    ):
        raise BoundTransportError("destination_denied")
    timeouts = request.extensions.get("timeout", {})
    if type(timeouts) is not dict or set(timeouts) - _TIMEOUT_KEYS or any(
        value is not None and not _timeout_value(value) for value in timeouts.values()
    ):
        raise BoundTransportError("destination_denied")
    headers = {}
    for name, value in request.headers.raw:
        key = name.lower()
        if (
            key in headers or key in _FORBIDDEN_HEADERS or key.startswith(b"proxy-")
            or key not in _DEFAULT_HEADERS | policy.allowed_headers
            or any(byte < 32 or byte == 127 for byte in value)
        ):
            raise BoundTransportError("destination_denied")
        headers[key] = value
    if headers.get(b"host") != policy.hostname.encode("ascii") or headers.get(
        b"connection", b"close"
    ).lower() not in {b"close", b"keep-alive"}:
        raise BoundTransportError("destination_denied")
    try:
        body = request.content
    except httpx.RequestNotRead:
        raise BoundTransportError("destination_denied") from None
    if (
        len(body) > policy.max_request_bytes or (policy.method == "GET" and body)
        or _decimal_length(headers.get(b"content-length", b"0")) != len(body)
    ):
        raise BoundTransportError("destination_denied")
    headers[b"connection"] = b"close"
    headers[b"accept-encoding"] = b"identity"
    return list(headers.items()), body, dict(timeouts)


class _Deadline:
    def __init__(self, seconds, deadline_at):
        self.budget = get_active_budget()
        started = monotonic()
        if self.budget is not None:
            seconds = self.budget.effective_timeout(seconds)
        self.end = started + seconds
        if deadline_at is not None:
            self.end = min(self.end, deadline_at)

    def remaining(self, phase_timeout=None, error=httpx.ReadTimeout):
        if self.budget is not None:
            try:
                self.budget.ensure_active()
            except RuntimeLimitExceeded as expired:
                raise expired from None
        remaining = self.end - monotonic()
        if remaining <= 0:
            raise error("timeout") from None
        return remaining if phase_timeout is None else min(remaining, phase_timeout)


def _system_addresses(hostname, port):
    return socket.getaddrinfo(
        hostname + ".", port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
    )


def _open_socket(family):
    return socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)


def _close_socket(sock):
    try:
        sock.close()
    except OSError:
        # A close error must not replace the first transport or budget error.
        pass


def _trust_context():
    context = ssl.create_default_context(cafile=certifi.where())
    context.set_alpn_protocols(["http/1.1"])
    return context


def _validate_header_block(block):
    # h11 collapses equal Content-Length values. Inspect the intact wire
    # lines first, while leaving HTTP syntax and chunk parsing to HTTP Core.
    status, *lines = block.split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.1 ([2-5][0-9]{2})(?: [^\r\n]*)?", status)
    if match is None:
        raise BoundTransportError(_FRAMING_ERROR)
    lengths = []
    encodings = []
    for line in lines:
        name, sep, value = line.partition(b":")
        name = name.lower()
        if not sep or _HEADER_NAME.fullmatch(name) is None or b"\r" in value or b"\n" in value:
            raise BoundTransportError(_FRAMING_ERROR)
        if name == b"content-length":
            lengths.append(_decimal_length(value.strip(b" \t")))
        if name == b"transfer-encoding":
            encodings.append(value.strip(b" \t").lower())
    code = int(match[1])
    if (
        len(lengths) > 1 or (encodings and (lengths or encodings != [b"chunked"]))
        or (code == 204 and (lengths or encodings))
    ):
        raise BoundTransportError(_FRAMING_ERROR)
    return code, lengths[0] if lengths else None


class _SocketStream(httpcore.NetworkStream):
    def __init__(self, sock, hostname, deadline, limits):
        self.socket = sock
        self.hostname = hostname
        self.deadline = deadline
        self.limits = limits
        self.pending = bytearray()
        self.headers_checked = False
        self.fixed_remaining = None

    def _receive(self, size, timeout):
        try:
            self.socket.settimeout(self.deadline.remaining(timeout))
            data = self.socket.recv(size)
        except TimeoutError:
            self.deadline.remaining()
            raise httpx.ReadTimeout("timeout") from None
        except OSError:
            self.deadline.remaining()
            raise httpx.ReadError("network_failed") from None
        self.deadline.remaining()
        return data

    def read(self, max_bytes, timeout=None):
        if not self.headers_checked:
            # At most the configured header cap is accumulated here, including
            # any body bytes coalesced in the final bounded socket read.
            while True:
                split = self.pending.find(b"\r\n\r\n")
                if split >= 0:
                    code, length = _validate_header_block(bytes(self.pending[:split]))
                    if length is not None and length > self.limits.max_body_bytes:
                        raise BoundTransportError("size_limit")
                    if code == 204:
                        length = 0
                    if 200 <= code < 300 and length is not None:
                        self.fixed_remaining = length - (len(self.pending) - split - 4)
                        if self.fixed_remaining < 0:
                            raise BoundTransportError(_FRAMING_ERROR)
                    self.headers_checked = True
                    break
                room = self.limits.max_header_bytes - len(self.pending)
                if room <= 0:
                    raise BoundTransportError("size_limit")
                chunk = self._receive(min(max_bytes, _READ_SIZE, room), timeout)
                if not chunk:
                    raise BoundTransportError(_FRAMING_ERROR)
                self.pending.extend(chunk)
        if self.pending:
            self.deadline.remaining()
            data = bytes(self.pending[:max_bytes])
            del self.pending[:max_bytes]
            return data
        data = self._receive(min(max_bytes, _READ_SIZE), timeout)
        if self.fixed_remaining is not None:
            self.fixed_remaining -= len(data)
            if self.fixed_remaining < 0:
                raise BoundTransportError(_FRAMING_ERROR)
        return data

    def write(self, buffer, timeout=None):
        if not buffer:
            return
        try:
            self.socket.settimeout(self.deadline.remaining(timeout, httpx.WriteTimeout))
            self.socket.sendall(buffer)
        except TimeoutError:
            self.deadline.remaining(error=httpx.WriteTimeout)
            raise httpx.WriteTimeout("timeout") from None
        except OSError:
            self.deadline.remaining(error=httpx.WriteTimeout)
            raise httpx.WriteError("network_failed") from None
        self.deadline.remaining(error=httpx.WriteTimeout)

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        if (
            server_hostname != self.hostname or not ssl_context.check_hostname
            or ssl_context.verify_mode != ssl.CERT_REQUIRED
        ):
            raise BoundConnectError("tls_failed")
        try:
            self.socket.settimeout(self.deadline.remaining(timeout, httpx.ConnectTimeout))
            self.socket = ssl_context.wrap_socket(self.socket, server_hostname=server_hostname)
        except TimeoutError:
            self.deadline.remaining(error=httpx.ConnectTimeout)
            raise httpx.ConnectTimeout("timeout") from None
        except OSError:
            self.deadline.remaining(error=httpx.ConnectTimeout)
            raise BoundConnectError("tls_failed") from None
        self.deadline.remaining(error=httpx.ConnectTimeout)
        if self.socket.selected_alpn_protocol() not in (None, "http/1.1"):
            raise BoundConnectError("tls_failed")
        return self

    def close(self):
        _close_socket(self.socket)

    def get_extra_info(self, info):
        if info == "ssl_object":
            return self.socket


class _Backend(httpcore.NetworkBackend):
    def __init__(self, destinations, deadline, limits):
        self.destinations = destinations
        self.deadline = deadline
        self.limits = limits
        self.stream = None

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        if (
            host != self.destinations.hostname or port != self.destinations.port
            or local_address is not None or socket_options or self.stream is not None
        ):
            raise BoundTransportError("destination_denied")

        last_error = BoundConnectError("network_failed")
        for endpoint in self.destinations.endpoints[:3]:
            sock = None
            try:
                remaining = self.deadline.remaining(timeout, httpx.ConnectTimeout)
                sock = _open_socket(endpoint.family)
                sock.settimeout(remaining)
                sock.connect(endpoint.sockaddr)
            except OSError as exc:
                if sock is not None:
                    _close_socket(sock)
                self.deadline.remaining(error=httpx.ConnectTimeout)
                last_error = (
                    httpx.ConnectTimeout("timeout") if isinstance(exc, TimeoutError)
                    else BoundConnectError("network_failed")
                )
                continue
            except BaseException:
                if sock is not None:
                    _close_socket(sock)
                raise

            try:
                self.deadline.remaining(error=httpx.ConnectTimeout)
                try:
                    peer = canonical_endpoint(sock.family, sock.getpeername(), endpoint.port)
                except (OSError, URLPolicyViolation, AttributeError):
                    raise BoundConnectError("peer_mismatch") from None
                if peer != endpoint:
                    raise BoundConnectError("peer_mismatch")
                self.stream = _SocketStream(sock, host, self.deadline, self.limits)
            except BaseException:
                _close_socket(sock)
                raise
            return self.stream

        raise last_error


class _OwnedPool:
    def __init__(self, backend):
        self.backend = backend
        self.pool = httpcore.ConnectionPool(
            ssl_context=_trust_context(), network_backend=backend,
            max_connections=1, max_keepalive_connections=0, http1=True, http2=False, retries=0,
        )
        self.closed = False

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.pool.close()
        finally:
            # Core does not yet own the stream when TLS establishment fails.
            if self.backend.stream is not None:
                self.backend.stream.close()


class _ResponseStream(httpx.SyncByteStream):
    def __init__(self, response, owner, deadline, limit):
        self.response = response
        self.owner = owner
        self.deadline = deadline
        self.limit = limit

    def __iter__(self):
        count = 0
        try:
            self.deadline.remaining()
            for chunk in self.response.iter_stream():
                self.deadline.remaining()
                count += len(chunk)
                if count > self.limit:
                    raise BoundTransportError("size_limit")
                yield chunk
            self.deadline.remaining()
        except httpcore.ProtocolError:
            raise BoundTransportError(_FRAMING_ERROR) from None
        finally:
            self.close()
        self.deadline.remaining()

    def close(self):
        if self.owner.closed:
            return
        try:
            self.response.close()
        finally:
            self.owner.close()


def _retry_after_header(headers):
    values = [value for name, value in headers if name.lower() == b"retry-after"]
    if len(values) != 1:
        return []
    value = values[0]
    if re.fullmatch(rb"[0-9]{1,9}", value):
        return [(b"retry-after", value)]
    if len(value) != 29 or not value.isascii():
        return []
    try:
        text = value.decode("ascii")
        if format_datetime(parsedate_to_datetime(text), usegmt=True) == text:
            return [(b"retry-after", value)]
    except (ValueError, TypeError, OverflowError):
        pass
    return []


class BoundTransport(httpx.BaseTransport):
    """Dedicated direct transport. Use make_bound_client to avoid bypass routes."""

    def __init__(
        self, policy: DestinationPolicy, limits: ResponseLimits, *,
        total_timeout: float, deadline_at: float | None = None, charge_tool_call: bool = False,
    ):
        if not _timeout_value(total_timeout) or total_timeout > 300:
            raise ValueError("Invalid transport deadline")
        self.policy = policy
        self.limits = limits
        self.total_timeout = total_timeout
        self.deadline_at = deadline_at
        self.charge_tool_call = charge_tool_call

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        deadline = _Deadline(self.total_timeout, self.deadline_at)
        headers, body, timeouts = _request_parts(self.policy, request)
        # The installed client logs full URLs at INFO, and Core's DEBUG
        # wire events can include peer-supplied headers. Require a safe
        # application logging configuration without altering global loggers.
        if logging.getLogger("httpx").isEnabledFor(logging.INFO) or any(
            logging.getLogger(name).isEnabledFor(logging.DEBUG)
            for name in ("httpcore.connection", "httpcore.http11")
        ):
            raise BoundTransportError("unsafe_logging")
        deadline.remaining(error=httpx.ConnectTimeout)
        try:
            records = _system_addresses(self.policy.hostname, 443)
        except OSError:
            deadline.remaining(error=httpx.ConnectTimeout)
            raise BoundConnectError("resolve_failed") from None
        deadline.remaining(error=httpx.ConnectTimeout)
        try:
            destinations = approve_bound_addresses(self.policy.hostname, 443, records)
        except URLPolicyViolation:
            raise BoundTransportError("destination_denied") from None
        deadline.remaining(error=httpx.ConnectTimeout)
        if self.charge_tool_call and deadline.budget is not None:
            deadline.budget.consume_tool_call()

        owner = _OwnedPool(_Backend(destinations, deadline, self.limits))
        response = None
        handed_off = False
        try:
            response = owner.pool.handle_request(httpcore.Request(
                method=self.policy.method, url=self.policy.url, headers=headers,
                content=body, extensions={"timeout": timeouts},
            ))
            deadline.remaining()
            status = response.status
            if 300 <= status < 400:
                raise BoundRedirectError("destination_denied")
            if status >= 400:
                headers = (
                    _retry_after_header(response.headers)
                    if self.limits.preserve_retry_after and status in RETRYABLE_STATUS_CODES
                    else []
                )
                return httpx.Response(status, headers=headers, content=b"")
            if not 200 <= status < 300:
                raise BoundTransportError(_FRAMING_ERROR)
            encodings = [
                value.lower() for key, value in response.headers
                if key.lower() == b"content-encoding"
            ]
            if encodings and encodings != [b"identity"]:
                raise BoundTransportError("invalid_encoding")
            stream = _ResponseStream(response, owner, deadline, self.limits.max_body_bytes)
            result = httpx.Response(status, headers=response.headers, stream=stream)
            handed_off = True
            return result
        except httpcore.ProtocolError:
            raise BoundTransportError(_FRAMING_ERROR) from None
        finally:
            if not handed_off:
                try:
                    if response is not None:
                        response.close()
                finally:
                    owner.close()


def make_bound_client(
    policy: DestinationPolicy, limits: ResponseLimits, *,
    total_timeout: float, deadline_at: float | None = None, charge_tool_call: bool = False,
):
    """Build a dedicated direct client; do not add mounts or a proxy."""
    return httpx.Client(
        transport=BoundTransport(
            policy, limits, total_timeout=total_timeout, deadline_at=deadline_at,
            charge_tool_call=charge_tool_call,
        ),
        trust_env=False, follow_redirects=False, timeout=total_timeout,
    )
