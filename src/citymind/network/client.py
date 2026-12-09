"""Central secure HTTP client for environmental data APIs."""

import math
from time import monotonic
from types import MappingProxyType
from urllib.parse import urlencode, urlsplit

import httpx

from citymind.audit.instrumentation import instrument_operation
from citymind.audit.context import resolve_operation_correlation_id
from citymind.audit.integration import record_audit_event
from citymind.audit.schemas import (
    AuditComponent,
    AuditEventType,
    AuditOutcome,
)

from citymind.network.access import require_provider_access
from citymind.network.bound_transport import (
    BoundConnectError,
    BoundRedirectError,
    BoundTransportError,
    DestinationPolicy,
    MUNICIPAL_RESPONSE_LIMITS,
    ResponseLimits,
    make_bound_client,
)

from citymind.network.config import (
    DEFAULT_RETRY_POLICY,
    RetryPolicy,
)
from citymind.network.errors import (
    NetworkRequestFailed,
    RetryExhausted,
    ResponseLimitExceeded,
    URLPolicyViolation,
)
from citymind.network.rate_limiter import (
    acquire_request_slot,
)
from citymind.network.retry import (
    is_retryable_status,
    wait_before_retry,
)
from citymind.network.url_policy import (
    ALLOWED_HOSTS,
    validate_outbound_url,
)
from citymind.runtime.context import ensure_active, get_active_budget

MUNICIPAL_MAX_RESPONSE_BYTES = MUNICIPAL_RESPONSE_LIMITS.max_body_bytes
IZMIR_MAX_RESPONSE_BYTES = MUNICIPAL_MAX_RESPONSE_BYTES

BOUNDED_MUNICIPAL_PROVIDERS = frozenset({
    "izmir_municipality",
    "vienna_municipality",
    "catalonia_xvpca",
})


# Only the fixed shapes emitted by the current refresh entry points are
# supported. No following of returned URLs or automatic page traversal.
_GENERIC_REQUESTS = MappingProxyType({
    ("openaq", "/v3/locations"): (
        (("coordinates", "38.4237,27.1428"), ("radius", 25000), ("limit", 100), ("page", 1)),
        ResponseLimits(256 * 1024, preserve_retry_after=True),
    ),
    ("openaq", "/v3/sensors/2078778/measurements"): (
        (("limit", 10), ("page", 1)),
        ResponseLimits(32 * 1024, preserve_retry_after=True),
    ),
    ("open_meteo", "/v1/forecast"): (
        (("latitude", 38.4237), ("longitude", 27.1428),
         ("current", "temperature_2m,relative_humidity_2m,wind_speed_10m"), ("timezone", "UTC")),
        ResponseLimits(8 * 1024, preserve_retry_after=True),
    ),
})


def parse_environmental_json(response: httpx.Response) -> dict:
    """Keep JSON decoder diagnostics and upstream payloads out of tracebacks."""
    ensure_active()
    try:
        body = response.json()
    except (ValueError, RecursionError):
        body = None
    ensure_active()
    if not isinstance(body, dict):
        raise ValueError("Invalid environmental JSON response")
    return body


def _authorize_request(provider, url, params, headers):
    validate_outbound_url(provider, url)
    parsed = urlsplit(url)
    hostname = ALLOWED_HOSTS[provider]
    if parsed.netloc != hostname or not url.startswith(f"https://{hostname}/"):
        raise URLPolicyViolation()
    if provider in BOUNDED_MUNICIPAL_PROVIDERS:
        if params is not None or headers is not None:
            raise URLPolicyViolation()
        target = url.removeprefix(f"https://{hostname}")
        limits = MUNICIPAL_RESPONSE_LIMITS
        allowed_headers = frozenset()
    else:
        approved = _GENERIC_REQUESTS.get((provider, parsed.path))
        if approved is None or "?" in url:
            raise URLPolicyViolation()
        expected, limits = approved
        if type(params) is not dict or set(params) != {key for key, _ in expected} or any(
            type(params[key]) is not type(value) or params[key] != value for key, value in expected
        ):
            raise URLPolicyViolation()
        target = parsed.path + "?" + urlencode(expected)
        allowed_headers = frozenset()
        if provider == "openaq":
            if type(headers) is not dict or len(headers) != 1:
                raise URLPolicyViolation()
            (name, value), = headers.items()
            if (
                type(name) is not str or name.lower() != "x-api-key"
                or type(value) is not str or not value or not value.isascii()
                or any(ord(char) <= 32 or ord(char) == 127 for char in value)
            ):
                raise URLPolicyViolation()
            allowed_headers = frozenset({b"x-api-key"})
        elif headers is not None:
            raise URLPolicyViolation()
        url = f"https://{hostname}{target}"
    policy = DestinationPolicy(hostname, "GET", target, allowed_headers)
    policy.validate_raw_url(url)
    return policy, limits


class SecureHTTPClient:
    """Bounded outbound GET requests."""

    def __init__(
        self,
        provider: str,
        *,
        timeout: float = 20.0,
        retry_policy: RetryPolicy = DEFAULT_RETRY_POLICY,
    ):
        if provider not in (
            "openaq",
            "open_meteo",
            "izmir_municipality",
            "vienna_municipality",
            "catalonia_xvpca",
        ):
            raise URLPolicyViolation()

        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or not 0 < timeout <= 60
        ):
            raise ValueError("Invalid HTTP timeout")

        if type(retry_policy) is not RetryPolicy:
            raise ValueError("Invalid retry policy")

        if provider in BOUNDED_MUNICIPAL_PROVIDERS:
            if retry_policy is DEFAULT_RETRY_POLICY:
                retry_policy = RetryPolicy(max_retries=0)

            if retry_policy.max_retries != 0:
                raise ValueError(
                    "Izmir provider requires zero retries"
                    if provider == "izmir_municipality"
                    else "Vienna provider requires zero retries"
                    if provider == "vienna_municipality"
                    else "Barcelona provider requires zero retries"
                )

        self._provider = provider
        self._timeout = timeout
        self._retry_policy = retry_policy

        self._closed = False

    def _request_once(self, policy, limits, timeout, deadline_at, headers=None):
        try:
            with make_bound_client(
                policy, limits, total_timeout=timeout, deadline_at=deadline_at, charge_tool_call=True,
            ) as client:
                return client.get(policy.url, headers=headers)
        except BoundRedirectError:
            raise NetworkRequestFailed() from None
        except BoundTransportError as exc:
            if exc.code == "size_limit":
                raise ResponseLimitExceeded() from None
            if exc.code == "destination_denied":
                raise URLPolicyViolation() from None
            raise NetworkRequestFailed() from None
        except BoundConnectError as exc:
            if exc.code == "resolve_failed":
                raise URLPolicyViolation() from None
            raise NetworkRequestFailed() from None

    def _get_bounded_municipal_response(self, url: str, timeout: float) -> httpx.Response:
        require_provider_access(self._provider)
        if self._closed or self._provider not in BOUNDED_MUNICIPAL_PROVIDERS:
            raise URLPolicyViolation()
        policy, limits = _authorize_request(self._provider, url, None, None)
        return self._request_once(policy, limits, timeout, monotonic() + timeout)

    def _get_bounded_izmir_response(self, url: str, timeout: float) -> httpx.Response:
        if self._provider != "izmir_municipality":
            raise URLPolicyViolation()
        return self._get_bounded_municipal_response(url, timeout)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def close(self):
        # Each request owns its HTTPX client and pool through consumption.
        self._closed = True

    @instrument_operation(
        AuditComponent.NETWORK,
        method="GET",
    )
    def get(
        self,
        url: str,
        *,
        params=None,
        headers=None,
    ) -> httpx.Response:
        """Execute a bounded, allowlisted GET request."""

        require_provider_access(self._provider)
        if self._closed:
            raise NetworkRequestFailed()
        policy, limits = _authorize_request(self._provider, url, params, headers)
        budget = get_active_budget()
        deadline_at = monotonic() + self._timeout
        for attempt in range(self._retry_policy.max_retries + 1):
            if budget is not None:
                budget.ensure_active()
            if monotonic() >= deadline_at:
                raise RetryExhausted()

            acquire_request_slot(self._provider)
            if budget is not None:
                budget.ensure_active()
            if monotonic() >= deadline_at:
                raise RetryExhausted()

            timeout = self._timeout
            if budget is not None:
                timeout = min(timeout, budget.limits.tool_timeout_seconds)

            retry_after = None
            try:
                response = self._request_once(policy, limits, timeout, deadline_at, headers)
            except (httpx.ConnectTimeout, httpx.ReadTimeout):
                if budget is not None:
                    budget.ensure_active()
            except httpx.HTTPError:
                raise NetworkRequestFailed() from None
            else:
                if budget is not None:
                    budget.ensure_active()
                if monotonic() >= deadline_at:
                    raise RetryExhausted()
                if 200 <= response.status_code < 300:
                    if self._provider not in BOUNDED_MUNICIPAL_PROVIDERS:
                        media = response.headers.get_list("content-type")
                        if len(media) != 1 or media[0].split(";", 1)[0].strip().lower() != "application/json":
                            raise NetworkRequestFailed()
                    return response
                if not is_retryable_status(response.status_code):
                    raise NetworkRequestFailed()
                retry_after = response.headers.get("Retry-After")

            if attempt >= self._retry_policy.max_retries:
                raise RetryExhausted()

            record_audit_event(
                AuditEventType.NETWORK_RETRY,
                AuditComponent.NETWORK,
                AuditOutcome.RETRY,
                correlation_id=resolve_operation_correlation_id(),
                metadata={
                    "provider": self._provider,
                    "method": "GET",
                    "attempt": attempt + 1,
                },
            )

            wait_before_retry(
                attempt + 1,
                retry_after=retry_after,
                policy=self._retry_policy,
                deadline_at=deadline_at,
            )

        raise RetryExhausted()
