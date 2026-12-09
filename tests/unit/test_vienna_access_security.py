"""Fail-closed provider access security regression tests."""

from unittest.mock import patch

import pytest

from citymind.network.access import (
    require_provider_access,
)

from citymind.network.client import SecureHTTPClient

from citymind.network.errors import URLPolicyViolation

from citymind.ingestion.vienna_municipality import (
    PROVIDER_ID,
    SOURCE_URL,
    ViennaProviderAccessDenied,
    ingest_vienna_observations,
    _fetch_vienna_once,
)


@pytest.mark.parametrize(
    "provider",
    [
        "izmir_municipality",
        "openaq",
        "open_meteo",
        "groq",
    ],
)
def test_existing_provider_access_preserved(provider):

    assert require_provider_access(provider) is None


@pytest.mark.parametrize(
    "provider",
    [
        "vienna_municipality",
        "barcelona_municipality",
        "unknown",
        "",
        None,
        True,
        123,
        [],
        "VIENNA_MUNICIPALITY",
    ],
)
def test_unapproved_provider_denied(provider):

    with pytest.raises(URLPolicyViolation):
        require_provider_access(provider)


@pytest.mark.parametrize(
    "entrypoint",
    [
        ingest_vienna_observations,
        _fetch_vienna_once,
    ],
)
def test_adapter_access_denied_before_client(entrypoint):

    with patch(
        "citymind.ingestion.vienna_municipality.SecureHTTPClient"
    ) as factory:

        with pytest.raises(ViennaProviderAccessDenied):
            entrypoint()

        factory.assert_not_called()


def test_network_access_denied_before_dns():

    with (
        patch(
            "citymind.audit.instrumentation.record_audit_event",
            return_value=True,
        ),
        patch(
            "citymind.network.bound_transport._system_addresses"
        ) as dns,
        patch(
            "citymind.network.client.acquire_request_slot"
        ) as slot,
        SecureHTTPClient(PROVIDER_ID) as client,
        patch("citymind.network.client.make_bound_client") as factory,
    ):

        with pytest.raises(URLPolicyViolation):
            client.get(SOURCE_URL)

        dns.assert_not_called()
        slot.assert_not_called()
        factory.assert_not_called()


def test_private_response_method_denied_before_transport():

    with SecureHTTPClient(PROVIDER_ID) as client:

        with patch("citymind.network.client.make_bound_client") as stream:

            with pytest.raises(URLPolicyViolation):
                client._get_bounded_municipal_response(
                    SOURCE_URL,
                    20.0,
                )

            stream.assert_not_called()
