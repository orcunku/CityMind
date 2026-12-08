"""Secure API configuration."""

import os

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class APISecurityConfig:
    viewer_key: str = field(repr=False)
    operator_key: str = field(repr=False)

    def __post_init__(self):
        for key in (
            self.viewer_key,
            self.operator_key,
        ):
            if (
                type(key) is not str
                or not 32 <= len(key) <= 256
                or not key.isascii()
                or not key.isalnum()
            ):
                raise ValueError(
                    "Invalid API security configuration"
                )

        if self.viewer_key == self.operator_key:
            raise ValueError(
                "API role keys must be different"
            )


def load_api_security_config() -> APISecurityConfig:
    return APISecurityConfig(
        viewer_key=os.getenv(
            "CITYMIND_API_VIEWER_KEY", ""
        ),
        operator_key=os.getenv(
            "CITYMIND_API_OPERATOR_KEY", ""
        ),
    )


def load_investigation_idempotency_config() -> str | None:
    """Return the trusted pair UUID only when keyed operations are enabled."""
    from uuid import UUID

    if os.getenv("CITYMIND_API_IDEMPOTENCY_ENABLED") != "true":
        return None
    configured = os.getenv("CITYMIND_IDEMPOTENCY_PAIR_ID", "")
    try:
        if str(UUID(configured)) == configured:
            return configured
    except ValueError:
        pass
    return None
