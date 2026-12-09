"""Offline DNS and SSRF security regression tests."""

import socket

import httpx
import pytest

from environmental_wire_support import install_wire

from citymind.network.client import SecureHTTPClient
from citymind.network.errors import URLPolicyViolation
from citymind.network.url_policy import (
    resolve_public_addresses,
)


PROVIDER = "izmir_municipality"

URL = (
    "https://openapi.izmir.bel.tr"
    "/api/ibb/cevre/havadegerleri/2026-12-03"
)


def dns_result(address):
    family = (
        socket.AF_INET6
        if ":" in address
        else socket.AF_INET
    )

    sockaddr = (
        (address, 443, 0, 0)
        if family == socket.AF_INET6
        else (address, 443)
    )

    return (
        family,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        sockaddr,
    )


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.0.0.2",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "100.64.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_restricted_dns_address(
    monkeypatch, address
):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            dns_result(address)
        ],
    )

    with pytest.raises(URLPolicyViolation):
        resolve_public_addresses(PROVIDER, URL)


def test_public_dns_addresses(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            dns_result("8.8.8.8"),
            dns_result("1.1.1.1"),
        ],
    )

    assert resolve_public_addresses(
        PROVIDER, URL
    ) == ("8.8.8.8", "1.1.1.1")


def test_mixed_dns_addresses_rejected(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            dns_result("8.8.8.8"),
            dns_result("127.0.0.1"),
        ],
    )

    with pytest.raises(URLPolicyViolation):
        resolve_public_addresses(PROVIDER, URL)


def test_duplicate_dns_addresses(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            dns_result("8.8.8.8"),
            dns_result("8.8.8.8"),
        ],
    )

    assert resolve_public_addresses(
        PROVIDER, URL
    ) == ("8.8.8.8",)


def test_empty_dns_response(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [],
    )

    with pytest.raises(URLPolicyViolation):
        resolve_public_addresses(PROVIDER, URL)


def test_dns_resolution_failure(monkeypatch):

    def failed_resolution(*args, **kwargs):
        raise socket.gaierror("Synthetic DNS failure")

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        failed_resolution,
    )

    with pytest.raises(URLPolicyViolation):
        resolve_public_addresses(PROVIDER, URL)


def test_excessive_dns_addresses(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            dns_result(f"8.8.8.{i}")
            for i in range(1, 66)
        ],
    )

    with pytest.raises(URLPolicyViolation):
        resolve_public_addresses(PROVIDER, URL)


def test_private_dns_blocks_http_transport(
    monkeypatch,
):
    calls = []

    def handler(request):
        calls.append(request)
        pytest.fail(
            "HTTP transport must not be reached"
        )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            dns_result("169.254.169.254")
        ],
    )

    monkeypatch.setattr(
        "citymind.network.client.acquire_request_slot",
        lambda provider: None,
    )

    with SecureHTTPClient(PROVIDER) as client:
        install_wire(monkeypatch, handler, resolve=False)

        with pytest.raises(URLPolicyViolation):
            client.get(URL)

    assert calls == []


def test_invalid_url_blocks_dns_resolution(
    monkeypatch,
):
    calls = []

    def forbidden_dns(*args, **kwargs):
        calls.append(args)
        pytest.fail(
            "DNS must not run for invalid URLs"
        )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        forbidden_dns,
    )

    with SecureHTTPClient(PROVIDER) as client:
        with pytest.raises(URLPolicyViolation):
            client.get("https://example.com/")

    assert calls == []
