"""Bound synchronous transport for the Groq generation operation."""

import json
from contextvars import ContextVar
from time import monotonic

import httpx

from citymind.audit.instrumentation import instrument_operation
from citymind.audit.schemas import AuditComponent
from citymind.network.bound_transport import BoundTransport, BoundTransportError, DestinationPolicy, ResponseLimits
from citymind.network.rate_limiter import acquire_request_slot
from citymind.runtime.context import get_active_budget


GROQ_BASE_URL = "https://api.groq.com"
GROQ_DEADLINE: ContextVar[float | None] = ContextVar("groq_deadline", default=None)
GROQ_REQUEST_BYTES = 256 * 1024
GROQ_RESPONSE_LIMITS = ResponseLimits(1024 * 1024)
_SDK_METADATA = frozenset({
    b"x-stainless-arch", b"x-stainless-async", b"x-stainless-lang",
    b"x-stainless-os", b"x-stainless-package-version", b"x-stainless-read-timeout",
    b"x-stainless-retry-count", b"x-stainless-runtime", b"x-stainless-runtime-version",
})
_POLICY = DestinationPolicy(
    "api.groq.com", "POST", "/openai/v1/chat/completions",
    frozenset({b"authorization", b"content-type"}),
    GROQ_REQUEST_BYTES,
)


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return fields


def _validate_body(request, model, max_output_tokens):
    try:
        body = request.content
        if not 0 < len(body) <= GROQ_REQUEST_BYTES:
            raise BoundTransportError("destination_denied")
        fields = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (httpx.RequestNotRead, ValueError, RecursionError):
        raise BoundTransportError("destination_denied") from None
    if (
        type(fields) is not dict
        or fields.keys() != {"model", "messages", "max_completion_tokens", "n", "stream", "temperature"}
        or fields["model"] != model
        or type(fields["max_completion_tokens"]) is not int
        or fields["max_completion_tokens"] != max_output_tokens
        or type(fields["n"]) is not int or fields["n"] != 1
        or fields["stream"] is not False
        or type(fields["temperature"]) not in (int, float) or fields["temperature"] != 0
    ):
        raise BoundTransportError("destination_denied")
    messages = fields["messages"]
    if type(messages) is not list or len(messages) not in (1, 2):
        raise BoundTransportError("destination_denied")
    roles = ("user",) if len(messages) == 1 else ("system", "user")
    for role, message in zip(roles, messages, strict=True):
        if (
            type(message) is not dict or message.keys() != {"role", "content"}
            or message["role"] != role
            or type(message["content"]) is not str or not message["content"].strip()
        ):
            raise BoundTransportError("destination_denied")


class SecureGroqTransport(httpx.BaseTransport):
    """Authorize the installed SDK envelope before delegating to bound I/O."""

    def __init__(self, timeout, model, api_key, max_output_tokens):
        self._timeout = timeout
        self._model = model
        self._authorization = "Bearer " + api_key
        self._max_output_tokens = max_output_tokens

    @instrument_operation(AuditComponent.NETWORK, provider="groq", method="POST")
    def handle_request(self, request: httpx.Request) -> httpx.Response:
        deadline = GROQ_DEADLINE.get()
        budget = get_active_budget()
        if budget is not None:
            budget.ensure_active()
        if deadline is None or monotonic() >= deadline:
            raise httpx.ConnectTimeout("timeout")

        _POLICY.validate_raw_url(str(request.url))
        metadata = [
            (name.lower(), value) for name, value in request.headers.raw
            if name.lower() in _SDK_METADATA
        ]
        if (
            request.method != "POST"
            or request.headers.get_list("authorization") != [self._authorization]
            or request.headers.get_list("content-type") != ["application/json"]
            or request.headers.get_list("x-stainless-retry-count") != ["0"]
            or len({name for name, _ in metadata}) != len(metadata)
            or any(len(value) > 256 or any(byte < 32 or byte >= 127 for byte in value)
                   for _, value in metadata)
        ):
            raise BoundTransportError("destination_denied")
        _validate_body(request, self._model, self._max_output_tokens)
        for name, _ in metadata:
            del request.headers[name.decode("ascii")]
        acquire_request_slot("groq")
        return BoundTransport(
            _POLICY, GROQ_RESPONSE_LIMITS, total_timeout=self._timeout, deadline_at=deadline,
        ).handle_request(request)


def create_secure_groq_http_client(timeout, *, model, api_key, max_output_tokens) -> httpx.Client:
    """Supply the SDK a single direct, redirect-free sync route."""
    return httpx.Client(
        transport=SecureGroqTransport(timeout, model, api_key, max_output_tokens),
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    )
