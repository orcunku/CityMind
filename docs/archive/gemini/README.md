# Dormant Gemini integration

Groq is the only supported external LLM provider. The LLM configuration loader defaults to disabled and requires no provider credentials in offline mode. To use the Groq provider where an entry point supports it, set `LLM_ENABLED=true`, `LLM_PROVIDER=groq`, the approved `LLM_MODEL` and `GROQ_API_KEY`. Enabled Groq configuration without a key fails validation. An explicit `LLM_PROVIDER=gemini` fails validation even when LLM use is disabled. Remove that setting or change it to `groq` for offline operation.

There is no secondary provider setting or automatic provider switching. If Groq fails during advisory generation, the existing application fallback returns unavailable advisory output. Gemini and Google API credential variables are not read by the supported provider loader. These settings do not enable LLM use in entry points that run without a provider.

The archived adapter and its SDK-specific tests are verbatim text files from the accepted I3 candidate. They are outside `src` and the test suite. Standard requirements omit `google-genai` and the direct `httpx2` pin. The installed `huggingface-hub` dependency still requires `httpx2` and its `httpcore2` dependency for the existing embedding stack. The legacy Python import path resolves to a compatibility class that rejects construction and generation without an SDK import. The archive is not included in the Docker runtime images.

Reactivation requires a reviewed code change, fresh outbound security and resource-ownership qualification, and explicit Project Owner approval. The previous unsatisfied Gemini transport and async lifecycle requirements still apply.
