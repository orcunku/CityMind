"""Verify the supported provider and its audit metadata boundary."""

import subprocess
import sys
import textwrap

from citymind.audit.metadata import sanitize_audit_metadata


def test_audit_provider_allowlist_rejects_dormant_gemini():
    assert sanitize_audit_metadata({"provider": "gemini"}) == {}
    assert sanitize_audit_metadata({"provider": "groq"}) == {"provider": "groq"}


def test_groq_construction_limits_google_namespace_imports():
    probe = textwrap.dedent("""
        import importlib.abc
        import sys

        attempts = []

        class Guard(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                # Generated OTLP types use protobuf and its native runtime.
                if (name.startswith("google.")
                        and name not in {"google._upb", "google._upb._message"}
                        and name != "google.protobuf"
                        and not name.startswith("google.protobuf.")):
                    attempts.append(name)
                    raise ImportError("Unexpected Google import", name=name)

        sys.meta_path.insert(0, Guard())

        from google.protobuf import descriptor_pb2
        from citymind.llm.config import LLMConfig
        from citymind.llm.factory import create_llm_provider
        from citymind.llm.groq_provider import GroqProvider

        assert descriptor_pb2.FileDescriptorProto
        config = LLMConfig(True, "groq", "openai/gpt-oss-120b", "fixture-key")
        with create_llm_provider(config) as provider:
            assert isinstance(provider, GroqProvider)
            assert not provider.closed
        assert provider.closed
        assert not attempts, attempts
    """)
    result = subprocess.run(
        [sys.executable, "-B", "-W", "error", "-c", probe],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr
