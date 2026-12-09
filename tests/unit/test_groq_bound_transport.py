"""Actual Groq SDK over the CityMind bound transport and a deterministic wire."""

import json
import logging
import ssl
import traceback
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import httpx
import pytest

from citymind.llm.config import LLMConfig
from citymind.llm.errors import LLMConnectionError, LLMRateLimitError, LLMResponseError, LLMTimeoutError
from citymind.llm.groq_provider import GroqProvider
from citymind.network import bound_transport as bound
from citymind.network import transport
from citymind.observability.request import active_request_id
from citymind.runtime import RuntimeLimitExceeded
from citymind.runtime.context import active_runtime, create_runtime_context
from environmental_wire_support import FixtureTLS, WireSocket, install_wire, public_records


KEY = "synthetic-groq-key-canary"
MODEL = "openai/gpt-oss-120b"
HOST = "api.groq.com"
TARGET = "/openai/v1/chat/completions"
PROMPT = "prompt-canary—quote"
EVIDENCE = "evidence-canary"
OUTPUT = "model-output-canary"
RESULT = {
    "id": "test", "object": "chat.completion", "created": 1, "model": MODEL,
    "choices": [{"index": 0, "finish_reason": "stop",
                 "message": {"role": "assistant", "content": OUTPUT}}],
    "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5},
}


def config(key=KEY):
    return LLMConfig(True, "groq", MODEL, key, timeout_seconds=5)


@pytest.fixture
def rate_slot(monkeypatch):
    slot = Mock()
    monkeypatch.setattr(transport, "acquire_request_slot", slot)
    return slot


def test_sdk_wire_contract_privacy_and_ownership(monkeypatch, caplog, capsys, rate_slot):
    seen = []
    resolutions = []
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("GROQ_BASE_URL", "https://wrong.example")

    def resolve(host, port):
        resolutions.append((host, port))
        return public_records("8.8.8.8" if len(resolutions) == 1 else "9.9.9.9")

    def exchange(request):
        seen.append(request)
        return httpx.Response(200, json=RESULT)

    monkeypatch.setattr(bound, "_system_addresses", resolve)
    sockets = install_wire(monkeypatch, exchange, resolve=False)
    token = active_request_id.set("internal-id-canary")
    try:
        with GroqProvider(config()) as provider:
            first = provider.generate_with_usage(PROMPT, system_prompt=EVIDENCE)
            assert first.text == OUTPUT and first.usage.total_tokens == 5
            assert provider.generate(PROMPT) == OUTPUT
            assert not provider._client.is_closed()
        assert provider._client.is_closed()
    finally:
        active_request_id.reset(token)

    assert resolutions == [(HOST, 443)] * 2 and rate_slot.call_count == 2
    assert [sock.peer for sock in sockets] == [("8.8.8.8", 443), ("9.9.9.9", 443)]
    assert all(sock.closed and sock.sni == HOST for sock in sockets)
    for request in seen:
        assert (request.method, request.url.raw_path, request.url.query) == ("POST", TARGET.encode(), b"")
        assert request.headers["host"] == HOST
        assert request.headers["authorization"] == "Bearer " + KEY
        assert request.headers["accept-encoding"] == "identity"
        assert not any(name.startswith(("x-stainless-", "proxy-", "x-request-", "idempotency"))
                       for name in request.headers)
        assert b"internal-id-canary" not in request.content
    assert json.loads(seen[0].content) == {
        "model": MODEL, "max_completion_tokens": 1024, "n": 1, "stream": False, "temperature": 0,
        "messages": [{"role": "system", "content": EVIDENCE}, {"role": "user", "content": PROMPT}],
    }
    diagnostics = caplog.text + "".join(capsys.readouterr())
    assert all(secret not in diagnostics for secret in (KEY, PROMPT, EVIDENCE, OUTPUT))
    assert transport.GROQ_DEADLINE.get() is None


@pytest.mark.parametrize(("status", "error"), [
    (401, LLMConnectionError), (403, LLMConnectionError), (429, LLMRateLimitError),
    (500, LLMConnectionError), (408, LLMTimeoutError), (504, LLMTimeoutError),
    (307, LLMConnectionError),
])
def test_sdk_status_is_sanitized_and_never_retried(monkeypatch, caplog, rate_slot, status, error):
    sockets = install_wire(monkeypatch, lambda _: httpx.Response(
        status, content=b"upstream-body-canary",
        headers={"location": "https://wrong.example/upstream-query-canary",
                 "x-should-retry": "true", "retry-after": "120"},
    ))
    with GroqProvider(config()) as provider, pytest.raises(error) as failure:
        provider.generate(PROMPT)
    assert rate_slot.call_count == 1
    assert len(sockets) == 1 and sockets[0].closed
    diagnostics = "".join(traceback.format_exception(failure.value)) + caplog.text
    for secret in (KEY, PROMPT, "upstream-body-canary", "upstream-query-canary"):
        assert secret not in diagnostics


@pytest.mark.parametrize(("headers", "body", "error"), [
    ({"content-type": "application/json"}, b"{invalid secret-response", LLMConnectionError),
    ({"content-type": "application/json"}, b"{}", LLMResponseError),
    ({"content-encoding": "gzip"}, b"secret-compressed-response", LLMConnectionError),
])
def test_sdk_bad_payload_is_closed_and_sanitized(monkeypatch, rate_slot, headers, body, error):
    sockets = install_wire(monkeypatch, lambda _: httpx.Response(200, headers=headers, content=body))
    with GroqProvider(config()) as provider, pytest.raises(error) as failure:
        provider.generate(PROMPT)
    assert len(sockets) == 1 and sockets[0].closed
    assert "secret-" not in "".join(traceback.format_exception(failure.value))


def test_sdk_request_exact_and_over_limit(monkeypatch, rate_slot):
    requests = []
    sockets = install_wire(monkeypatch, lambda req: requests.append(req) or httpx.Response(200, json=RESULT))
    with GroqProvider(config()) as provider:
        assert provider.generate("a") == OUTPUT
        overhead = len(requests.pop().content) - 1
        exact = "a" * (transport.GROQ_REQUEST_BYTES - overhead)
        assert provider.generate(exact) == OUTPUT
        with pytest.raises(LLMConnectionError):
            provider.generate(exact + "a")
    assert [len(req.content) for req in requests] == [transport.GROQ_REQUEST_BYTES]
    assert len(sockets) == 2 and all(sock.closed for sock in sockets)


def test_sdk_response_exact_and_over_limit(monkeypatch, rate_slot):
    payload = json.dumps(RESULT).encode()
    exact = payload.ljust(transport.GROQ_RESPONSE_LIMITS.max_body_bytes, b" ")
    bodies = iter((exact, exact + b" "))
    sockets = install_wire(monkeypatch, lambda _: httpx.Response(
        200, content=next(bodies), headers={"content-type": "application/json"},
    ))
    with GroqProvider(config()) as provider:
        assert provider.generate(PROMPT) == OUTPUT
        with pytest.raises(LLMConnectionError):
            provider.generate(PROMPT)
    assert len(sockets) == 2 and all(sock.closed for sock in sockets)


@pytest.mark.parametrize("kind", ["dns", "connect", "peer", "tls", "read"])
def test_sdk_network_failures_never_redispatch(monkeypatch, rate_slot, kind):
    class FaultSocket(WireSocket):
        def connect(self, address):
            if kind == "connect":
                raise OSError("private-connect-details")
            super().connect(address)

        def getpeername(self):
            return ("9.9.9.9", 443) if kind == "peer" else super().getpeername()

        def recv(self, size):
            assert kind == "read"
            raise TimeoutError("private-read-details")

    class TLS(FixtureTLS):
        def wrap_socket(self, sock, *, server_hostname):
            if kind == "tls":
                raise ssl.SSLCertVerificationError("private-tls-details")
            return super().wrap_socket(sock, server_hostname=server_hostname)

    sock = FaultSocket(None)
    open_socket = Mock(return_value=sock)
    monkeypatch.setattr(bound, "_open_socket", open_socket)
    monkeypatch.setattr(bound, "_system_addresses", lambda host, port: public_records(
        "127.0.0.1" if kind == "dns" else "8.8.8.8",
    ))
    monkeypatch.setattr(bound, "_trust_context", TLS)
    with GroqProvider(config()) as provider:
        with pytest.raises(LLMTimeoutError if kind == "read" else LLMConnectionError) as failure:
            provider.generate(PROMPT)
    assert rate_slot.call_count == 1 and open_socket.call_count == int(kind != "dns")
    assert sock.closed is (kind != "dns")
    if kind != "read":
        assert not sock.request_bytes and sock.sni is None
    assert "private-" not in "".join(traceback.format_exception(failure.value))


def test_sdk_preserves_first_parent_deadline_and_resets_context(monkeypatch, rate_slot):
    now = [10.0]
    monkeypatch.setattr("citymind.runtime.budget.time", SimpleNamespace(monotonic=lambda: now[0]))
    context = create_runtime_context()

    def late_dns(host, port):
        now[0] += 1000
        return public_records()

    monkeypatch.setattr(bound, "_system_addresses", late_dns)
    dial = Mock(side_effect=AssertionError("Dial after expired DNS"))
    monkeypatch.setattr(bound, "_open_socket", dial)
    token = active_runtime.set(context)
    try:
        with GroqProvider(config()) as provider, pytest.raises(RuntimeLimitExceeded) as failure:
            provider.generate(PROMPT)
        with pytest.raises(RuntimeLimitExceeded) as repeated:
            context.budget.ensure_active()
        assert failure.value.code == repeated.value.code
    finally:
        active_runtime.reset(token)
    dial.assert_not_called()
    assert transport.GROQ_DEADLINE.get() is None


def test_sdk_unsafe_logging_denies_before_sdk_or_network(monkeypatch, caplog, rate_slot):
    caplog.set_level(logging.DEBUG, logger="groq._base_client")
    dial = Mock()
    monkeypatch.setattr(bound, "_system_addresses", dial)
    with GroqProvider(config()) as provider, pytest.raises(LLMConnectionError, match="logging"):
        provider.generate(PROMPT)
    dial.assert_not_called()
    rate_slot.assert_not_called()
    assert PROMPT not in caplog.text


@pytest.mark.parametrize("alter", ["endpoint", "query", "model", "host", "extension", "credential"])
def test_sdk_policy_rejects_altered_envelope_before_dns(monkeypatch, rate_slot, alter):
    dial = Mock()
    monkeypatch.setattr(bound, "_system_addresses", dial)
    original = transport.SecureGroqTransport.handle_request

    def change_request(self, request):
        if alter == "endpoint":
            request.url = request.url.copy_with(path="/openai/v1/models")
        elif alter == "query":
            request.url = request.url.copy_with(query=b"a=1&a=2")
        elif alter == "host":
            request.headers["host"] = "wrong.example"
        elif alter == "extension":
            request.extensions["sni_hostname"] = "wrong.example"
        elif alter == "credential":
            request.headers["authorization"] = "Bearer foreign-canary"
        else:
            body = json.loads(request.content)
            body["model"] = "unauthorized"
            request.headers.pop("content-length")
            request = httpx.Request("POST", request.url, json=body, headers=request.headers)
        return original(self, request)

    monkeypatch.setattr(transport.SecureGroqTransport, "handle_request", change_request)
    with GroqProvider(config()) as provider, pytest.raises(LLMConnectionError):
        provider.generate(PROMPT)
    dial.assert_not_called()


def test_sdk_concurrent_credentials_remain_per_client(monkeypatch, rate_slot):
    seen = []
    sockets = install_wire(monkeypatch, lambda req: seen.append(req) or httpx.Response(200, json=RESULT))

    def generate(key):
        with GroqProvider(config(key)) as provider:
            return provider.generate(key + "-prompt")

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert list(workers.map(generate, ("credential-a", "credential-b"))) == [OUTPUT] * 2
    assert {
        (req.headers["authorization"], json.loads(req.content)["messages"][0]["content"]) for req in seen
    } == {("Bearer credential-a", "credential-a-prompt"), ("Bearer credential-b", "credential-b-prompt")}
    assert len(sockets) == 2 and all(sock.closed for sock in sockets)


def test_real_sdk_keeps_budget_and_audit_contract(monkeypatch, rate_slot):
    from citymind.llm.structured import generate_investigation_output

    records = Mock()
    monkeypatch.setattr("citymind.audit.instrumentation.record_audit_event", records)
    responses = iter((httpx.Response(200, json=RESULT), httpx.Response(503, content=b"raw-error-canary")))
    sockets = install_wire(monkeypatch, lambda _: next(responses))
    context = create_runtime_context()
    token = active_runtime.set(context)
    try:
        with GroqProvider(config()) as provider:
            # Successful wire transport does not make invalid model output acceptable.
            with pytest.raises(LLMResponseError):
                generate_investigation_output(provider, PROMPT + EVIDENCE)
            first = context.budget.snapshot()
            assert first["llm_calls"] == 1 and first["total_tokens"] == 5
            assert first["reserved_tokens"] == first["active_token_reservations"] == 0
            with pytest.raises(LLMConnectionError):
                generate_investigation_output(provider, PROMPT + EVIDENCE)
            second = context.budget.snapshot()
            assert second["llm_calls"] == 2 and second["total_tokens"] > first["total_tokens"]
            assert second["reserved_tokens"] == second["active_token_reservations"] == 0
            assert second["retries"] == second["tool_calls"] == 0
    finally:
        active_runtime.reset(token)
    assert rate_slot.call_count == len(sockets) == 2 and all(sock.closed for sock in sockets)
    assert records.call_count >= 4
    for secret in (KEY, PROMPT, EVIDENCE, OUTPUT, "raw-error-canary"):
        assert secret not in repr(records.call_args_list)
