"""Strict outbound URL policy for trusted API providers."""

import re
import socket
from dataclasses import dataclass
from datetime import date
from ipaddress import IPv6Address, ip_address, ip_network
from itertools import islice
from types import MappingProxyType
from urllib.parse import urlsplit

from citymind.network.errors import URLPolicyViolation
from citymind.network.barcelona_query import validate_barcelona_url


ALLOWED_HOSTS = MappingProxyType({
    "catalonia_xvpca": "analisi.transparenciacatalunya.cat",
    "vienna_municipality": "www.wien.gv.at",
    "izmir_municipality": "openapi.izmir.bel.tr",
    "openaq": "api.openaq.org",
    "open_meteo": "api.open-meteo.com",
    "groq": "api.groq.com",
})


ALLOWED_PATH_PREFIXES = MappingProxyType({
    "catalonia_xvpca": ("/resource/tasf-thgu.json",),
    "vienna_municipality": ("/ma22-lgb/umweltgut/lumesakt-v2.csv",),
    "izmir_municipality": ("/api/ibb/cevre/havadegerleri/",),
    "openaq": ("/v3/",),
    "open_meteo": ("/v1/forecast",),
    "groq": ("/openai/v1/",),
})


MAX_URL_LENGTH = 8192


def validate_outbound_url(
    provider: str,
    url: str,
) -> str:
    """Reject destinations outside the provider allowlist."""

    if (
        type(provider) is not str
        or provider not in ALLOWED_HOSTS
    ):
        raise URLPolicyViolation()

    if (
        type(url) is not str
        or not url
        or len(url) > MAX_URL_LENGTH
    ):
        raise URLPolicyViolation()

    if not url.isascii():
        raise URLPolicyViolation()

    if any(
        ord(character) <= 32
        or ord(character) == 127
        for character in url
    ):
        raise URLPolicyViolation()

    if "\\" in url or "#" in url:
        raise URLPolicyViolation()

    try:
        parsed = urlsplit(url)

        hostname = parsed.hostname
        port = parsed.port

    except (ValueError, UnicodeError):
        raise URLPolicyViolation() from None

    if parsed.scheme != "https":
        raise URLPolicyViolation()

    if (
        parsed.username is not None
        or parsed.password is not None
    ):
        raise URLPolicyViolation()

    expected_host = ALLOWED_HOSTS[provider]

    if hostname != expected_host:
        raise URLPolicyViolation()

    if port not in (None, 443):
        raise URLPolicyViolation()

    if parsed.netloc.lower() not in (
        expected_host,
        f"{expected_host}:443",
    ):
        raise URLPolicyViolation()

    path = parsed.path

    if not path.startswith("/"):
        raise URLPolicyViolation()

    if (
        "%" in path
        or "//" in path
        or any(
            segment in (".", "..")
            for segment in path.split("/")
        )
    ):
        raise URLPolicyViolation()

    if provider == "catalonia_xvpca":
        return validate_barcelona_url(url)

    if provider == "vienna_municipality":
        if url != (
            "https://www.wien.gv.at"
            "/ma22-lgb/umweltgut/lumesakt-v2.csv"
        ):
            raise URLPolicyViolation()
        return url

    if provider == "izmir_municipality":
        if "?" in url:
            raise URLPolicyViolation()

        match = re.fullmatch(
            r"/api/ibb/cevre/havadegerleri/"
            r"([0-9]{4}-[0-9]{2}-[0-9]{2})",
            path,
        )

        if match is None:
            raise URLPolicyViolation()

        try:
            date.fromisoformat(match.group(1))
        except ValueError:
            raise URLPolicyViolation() from None

        return url

    allowed_prefixes = ALLOWED_PATH_PREFIXES[provider]

    if not any(
        path.startswith(prefix)
        if prefix.endswith("/")
        else path == prefix
        for prefix in allowed_prefixes
    ):
        raise URLPolicyViolation()

    return url


def validate_public_ip(address: str) -> str:
    """Reject non-public and special-purpose IP addresses."""

    import ipaddress

    try:
        ip = ipaddress.ip_address(address)

    except (ValueError, TypeError):
        raise URLPolicyViolation() from None

    if (
        ip.version == 6
        and ip.ipv4_mapped is not None
    ):
        ip = ip.ipv4_mapped

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise URLPolicyViolation()

    return str(ip)


def validate_resolved_addresses(
    addresses: list[str],
) -> tuple[str, ...]:
    """Validate every resolved destination address."""

    if (
        type(addresses) is not list
        or not 1 <= len(addresses) <= 64
    ):
        raise URLPolicyViolation()

    validated = tuple(
        validate_public_ip(address)
        for address in addresses
    )

    return tuple(dict.fromkeys(validated))

def resolve_public_addresses(
    provider: str,
    url: str,
) -> tuple[str, ...]:
    """Resolve an allowlisted host and reject non-public IPs."""

    import socket

    validate_outbound_url(provider, url)

    hostname = ALLOWED_HOSTS[provider]

    try:
        results = socket.getaddrinfo(
            hostname,
            443,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )

    except OSError:
        raise URLPolicyViolation() from None

    addresses = list(dict.fromkeys(
        result[4][0]
        for result in results
    ))

    return validate_resolved_addresses(addresses)


# The bound transport has a stricter policy than the legacy DNS preflight.
# This deliberately excludes whole special-purpose blocks, including globally
# routed exceptions within them. It is not a complete registry snapshot.
_BOUND_EXCLUSIONS = tuple(map(ip_network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
    "2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20",
)))
_PUBLIC_V6 = ip_network("2000::/3")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True, slots=True)
class NumericEndpoint:
    family: socket.AddressFamily
    address: str
    port: int

    @property
    def sockaddr(self):
        if self.family == socket.AF_INET6:
            return self.address, self.port, 0, 0
        return self.address, self.port


@dataclass(frozen=True, slots=True)
class ApprovedAddressSet:
    hostname: str
    port: int
    endpoints: tuple[NumericEndpoint, ...]


def validate_bound_hostname(hostname: str) -> None:
    if type(hostname) is not str or len(hostname) > 253:
        raise URLPolicyViolation()
    labels = hostname.split(".")
    if (
        len(labels) < 2
        or not labels[-1][0:1].isalpha()
        or any(_DNS_LABEL.fullmatch(label) is None for label in labels)
    ):
        raise URLPolicyViolation()


def canonical_endpoint(family, sockaddr, port: int) -> NumericEndpoint:
    if family not in (socket.AF_INET, socket.AF_INET6) or type(sockaddr) is not tuple:
        raise URLPolicyViolation()
    parts = 2 if family == socket.AF_INET else 4
    if len(sockaddr) != parts or any(type(value) is not int or value != 0 for value in sockaddr[2:]):
        raise URLPolicyViolation()
    address, actual_port = sockaddr[:2]
    if type(address) is not str or "%" in address or type(actual_port) is not int or actual_port != port:
        raise URLPolicyViolation()
    try:
        ip = ip_address(address)
    except ValueError:
        raise URLPolicyViolation() from None
    expected_version = 4 if family == socket.AF_INET else 6
    if ip.version != expected_version:
        raise URLPolicyViolation()
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
        family = socket.AF_INET
    return NumericEndpoint(socket.AddressFamily(family), str(ip), port)


def approve_bound_addresses(hostname: str, port: int, records) -> ApprovedAddressSet:
    """Validate all records before returning any destination to the dialer."""
    validate_bound_hostname(hostname)
    if type(port) is not int or port != 443:
        raise URLPolicyViolation()
    try:
        records = tuple(islice(records, 65))
    except TypeError:
        raise URLPolicyViolation() from None
    if not 1 <= len(records) <= 64:
        raise URLPolicyViolation()
    endpoints = []
    for record in records:
        if type(record) is not tuple or len(record) != 5:
            raise URLPolicyViolation()
        family, kind, protocol, canonical_name, sockaddr = record
        if kind != socket.SOCK_STREAM or protocol != socket.IPPROTO_TCP or canonical_name != "":
            raise URLPolicyViolation()
        endpoint = canonical_endpoint(family, sockaddr, port)
        ip = ip_address(endpoint.address)
        if (
            not ip.is_global or ip.is_private or ip.is_multicast or ip.is_reserved
            or ip.is_loopback or ip.is_link_local or ip.is_unspecified
            or (isinstance(ip, IPv6Address) and (ip.is_site_local or ip not in _PUBLIC_V6))
            or any(ip in prefix for prefix in _BOUND_EXCLUSIONS)
        ):
            raise URLPolicyViolation()
        endpoints.append(endpoint)
    return ApprovedAddressSet(hostname, port, tuple(dict.fromkeys(endpoints)))
