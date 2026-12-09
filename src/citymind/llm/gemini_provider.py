"""Fail-closed compatibility entry point for the dormant Gemini adapter."""

from citymind.llm.errors import LLMConfigurationError


class GeminiProvider:
    """Reject legacy adapter construction and invocation without loading an SDK."""

    def __init__(self, config):
        raise LLMConfigurationError("Gemini is unavailable in the supported runtime")

    def generate(self, prompt, *, system_prompt=None):
        raise LLMConfigurationError("Gemini is unavailable in the supported runtime")
