"""Regression coverage for the supported provider boundary."""

import subprocess
import sys
import textwrap

import pytest

from citymind.llm.config import LLMConfig
from citymind.llm.errors import LLMConfigurationError
from citymind.llm.gemini_provider import GeminiProvider


@pytest.mark.parametrize("provider", ["gemini", "groq"])
def test_legacy_entry_point_cannot_construct_or_generate(provider):
    config = LLMConfig(True, provider, "existing-model", "unused-key")
    with pytest.raises(LLMConfigurationError, match="Gemini is unavailable"):
        GeminiProvider(config)
    adapter = object.__new__(GeminiProvider)
    with pytest.raises(LLMConfigurationError, match="Gemini is unavailable"):
        adapter.generate("example")


def test_provider_entry_points_work_without_dormant_sdk(monkeypatch):
    """Fail on SDK import attempts, even if those imports would be caught."""
    for name in ("LLM_ENABLED", "LLM_PROVIDER", "LLM_MODEL", "GROQ_API_KEY",
                 "GEMINI_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    probe = textwrap.dedent("""
        import importlib.abc
        import os
        import sys
        from unittest.mock import patch

        attempted = []

        class Guard(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if any(name == blocked or name.startswith(blocked + ".")
                       for blocked in ("google.genai", "httpx2", "httpcore2")):
                    attempted.append(name)
                    raise ImportError("Dormant SDK import", name=name)

        sys.meta_path.insert(0, Guard())
        from citymind.llm.config import load_llm_config
        from citymind.llm.errors import LLMConfigurationError, LLMConnectionError
        from citymind.llm.factory import create_llm_provider
        from citymind.llm.gemini_provider import GeminiProvider

        def expect_failure(error, call):
            try:
                call()
            except error:
                return
            raise AssertionError("Provider policy failed open")

        expect_failure(LLMConfigurationError, lambda: create_llm_provider(load_llm_config()))
        os.environ.update(LLM_ENABLED="true", LLM_MODEL="openai/gpt-oss-120b",
                          LLM_PROVIDER="gemini", GEMINI_API_KEY="test-gemini", GOOGLE_API_KEY="test-google")
        expect_failure(LLMConfigurationError, load_llm_config)

        # Secondary settings are unsupported and never drive selection or retry.
        os.environ.update(LLM_PROVIDER="groq", GROQ_API_KEY="test-groq",
                          LLM_SECONDARY_PROVIDER="gemini", LLM_FALLBACK_PROVIDER="gemini")
        config = load_llm_config()
        expect_failure(LLMConfigurationError, lambda: GeminiProvider(config))
        with patch("citymind.llm.groq_provider.GroqProvider") as groq:
            assert create_llm_provider(config) is groq.return_value
            groq.side_effect = LLMConnectionError("fixture failure")
            expect_failure(LLMConnectionError, lambda: create_llm_provider(config))
            assert groq.call_count == 2

        assert not attempted, attempted
    """)
    result = subprocess.run(
        [sys.executable, "-B", "-W", "error", "-c", probe],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr
