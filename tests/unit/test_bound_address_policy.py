import socket
from dataclasses import FrozenInstanceError

import pytest

from citymind.network.errors import URLPolicyViolation
from citymind.network.url_policy import approve_bound_addresses


def record(address, family=socket.AF_INET, port=443):
    endpoint = (address, port) if family == socket.AF_INET else (address, port, 0, 0)
    return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", endpoint


def test_approved_addresses_are_ordered_deduplicated_and_immutable():
    approved = approve_bound_addresses("bound.example", 443, [
        record("8.8.8.8"),
        record("::ffff:8.8.8.8", socket.AF_INET6),
        record("2606:4700::1111", socket.AF_INET6),
        record("1.1.1.1"),
    ])
    assert approved.hostname == "bound.example" and approved.port == 443
    assert [endpoint.sockaddr for endpoint in approved.endpoints] == [
        ("8.8.8.8", 443), ("2606:4700::1111", 443, 0, 0), ("1.1.1.1", 443),
    ]
    assert approved.endpoints[0].family == socket.AF_INET
    with pytest.raises(FrozenInstanceError):
        approved.port = 80
    with pytest.raises(FrozenInstanceError):
        approved.endpoints[0].address = "127.0.0.1"


@pytest.mark.parametrize("address", [
    "0.5.0.1", "10.1.2.3", "100.100.100.200", "127.0.0.1", "169.254.169.254",
    "172.16.0.1", "192.0.0.9", "192.0.2.1", "192.88.99.1", "192.168.1.1",
    "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.1.1.1", "255.255.255.255",
    "168.63.129.16", "::", "::1", "fe80::1", "fec0::1", "2001:4860::1%1", "fc00::1",
    "2001::1", "2001:db8::1", "2002::1", "3fff::1", "ff00::1", "::ffff:127.0.0.1",
])
def test_one_special_address_rejects_entire_mixed_answer(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with pytest.raises(URLPolicyViolation):
        approve_bound_addresses("bound.example", 443, [record("8.8.8.8"), record(address, family)])


@pytest.mark.parametrize("records", [
    [], [record("8.8.8.8")] * 65, [record("8.8.8.8", port=80)],
    [record("8.8.8.8", socket.AF_INET6)], [record("2606:4700::1")],
    [(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2606:4700::1", 443, 0, 2))],
    [(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))],
    [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_UDP, "", ("8.8.8.8", 443))],
    [(socket.AF_UNIX, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", "/tmp/elsewhere")],
    [record("not-an-address")], [(socket.AF_INET,)],
])
def test_malformed_or_oversized_resolution_is_rejected(records):
    with pytest.raises(URLPolicyViolation):
        approve_bound_addresses("bound.example", 443, records)
