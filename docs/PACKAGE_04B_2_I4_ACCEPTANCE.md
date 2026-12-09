# Package 04B.2-I4 technical acceptance

Date: 2026-12-09
Status: **TECHNICALLY_ACCEPTED_WITH_NON_BLOCKING_FINDINGS**

| Decision or verification | Result |
|---|---|
| Project Owner approval date | 2026-12-09 |
| Owner acceptance scope | P04B.2-I4 only |
| Technical Lead recommendation | ACCEPT_WITH_NON_BLOCKING_FINDINGS |
| Independent auditor recommendation | ACCEPT_WITH_NON_BLOCKING_FINDINGS |
| Explicit Project Owner acceptance | APPROVED |
| V10C.1 Owner verification | PASS |
| V10A evidence preservation | PARTIAL |
| Local commit | Authorized, pending execution by the Project Owner in Terminal 1 |
| GitHub push | Not authorized |
| ENG-013 | OPEN |
| Package 04 | OPEN |
| Production readiness | NOT APPROVED |

## Scope and architectural decisions

- Groq is the sole supported external LLM provider. The configuration loader defaults to disabled and requires a model and Groq credential when enabled. The factory uses the existing bound Groq transport.
- Gemini is dormant on supported runtime paths. The loader rejects an explicit Gemini selection even in disabled mode. Enforcement applies where the loader or provider validation is called. The API investigation path currently supplies no LLM provider.
- The provider-independent interface remains available for explicit injection, including deterministic replay fixtures. A Groq advisory failure uses the existing unavailable-advisory fallback. There is no automatic provider fallback.
- The legacy Gemini class rejects construction and generation without importing the SDK. The original adapter and seven SDK-specific test modules are preserved as byte-identical text archives outside runtime imports, Docker runtime copies and normal test discovery. Reactivation requires reviewed changes, renewed outbound security and lifecycle qualification, and explicit Project Owner approval. [Gemini archive](archive/gemini/README.md)

## Audited checkpoint and I3 delta

| Item | Identity |
|---|---|
| Branch | `wip/package-04-reliability` |
| Audited HEAD | `3c791a667bb62035c3c4d141344eaeb2b6c90e0f` |
| I4 source/test manifest, 415 paths | `986ff4d11c0fb0595dab74267f373a99649f44c774769d587e529be44cdd8ab2` |
| Accepted I3 source/test manifest, 421 paths | `9bfa011cfde27813d5d0ae6a2bb8be9377e1384646a694bb0bec6313e29f07d2` |

The audited HEAD above identifies the implementation checkpoint. The forthcoming documentation-only commit will record Owner acceptance, the findings register and the engineering protocol.

V9 independently reconstructed the accepted I3 source/test manifest. I4 changes the LLM configuration, factory and legacy Gemini module, updates three LLM config and factory test modules, adds one isolation module, and retires seven Gemini-specific test modules. The I4 checkpoint also removes the direct Gemini SDK and HTTPX2 pins from the standard requirements, updates the example defaults, and adds the archive and handover. The previously accepted Groq provider, bound transport and environmental transport belong to the I1–I3 baseline. All other source/test paths match accepted I3. [I4 checkpoint handover](PACKAGE_04_I4_WIP_HANDOVER.md)

The migration is **5176 previous identities − 128 retired + 6 added = 5054 active identities**. Retirements comprise 117 Gemini module identities and 11 cross-provider cases. Surviving identities retain their relative order. The I3 collection count comes from the Owner baseline. V9 reconstructed the I3 manifest without re-collecting I3.

## Owner validation V1 through V8

The Owner evidence records these results by execution step. Focused runs overlap the full regression and their counts are per execution.

| Validation | Recorded result |
|---|---|
| Provider isolation | 265 passed |
| I1/I2 transport | 157 passed |
| Replay policy | 5 passed |
| Real TCP/TLS | 22 passed |
| Compatibility | 843 passed |
| Full regression | 5054 passed |
| Fresh deterministic benchmarks | 2 runs × 46 scenarios |
| FastAPI health and readiness | HTTP 200 on each endpoint |
| Streamlit server health | HTTP 200 |

The Owner ledger records successful collection, migration verification and benchmark validators, including validation of the historical artifact. Both fresh outputs match the historical SHA-256. The Owner evidence is at `/workspaces/citymind-reports/evidence/p04b2-i4-owner.J6egP4VG`. Recovery provenance is at `/workspaces/citymind-reports/evidence/p04b2-i4-recovery.IVQQjWUD`.

## Independent audit V9 and preservation V10A

V9 independently reproduced **265 provider isolation passes**, **5054 full regression passes** and **one fresh deterministic benchmark of 46 scenarios**. The benchmark SHA-256 matches the historical output, `ccb04ce6a3eb7f61c38cd66a69c3c0b5bc45837ee0c69ed9e37019f810b17380`. V9 reproduced the I1/I2, TCP/TLS, replay-policy and compatibility suites within the full regression. Startup evidence came from the Owner run.

V10A remains **PARTIAL**. The surviving original report, isolation log, full-regression log, benchmark output and benchmark stderr are preserved at `/workspaces/citymind-reports/evidence/p04b2-i4-v9-audit.NqpZqYor`. The independent run produced no original runner script, command ledger or exit-code ledger file. These remain missing.

| Artifact | SHA-256 |
|---|---|
| Original V9 report | `e4e375aa9f8c3a97496e234dfd7fc1a38e2c8237df3b37e224882fd8788e632f` |
| Preserved audit evidence manifest | `b6bb72a9e40c59ec91b9b98b5d848dd91474b208d133d42a55dd33ed6beb2c2c` |

## Remaining limitations

- Clean installation without Gemini SDK, Docker builds and hosted CI remain unverified. The existing virtual environment contains the dormant SDK. The embedding stack still brings in HTTPX2 and HTTPCore2. Dependency locking and supply-chain verification remain incomplete.
- Owner execution evidence has missing or unhashed drivers and incomplete invocation records. The independent evidence gaps above remain. V9 did not independently repeat startup, the separate focused suites or a second benchmark.
- TCP/TLS evidence used local loopback with substituted resolution, approval and trust components. Live Groq DNS and certifi validation remain untested. Bound transport has residual resolver, trust, endpoint selection and synchronous cancellation limitations. Observability, Chroma and model download paths require separate egress review.
- Unsupported provider configuration enforcement remains local to validation callers. A stale Gemini metadata label and gaps in isolation test coverage remain. Startup smoke covered shallow readiness and unauthenticated service health with LLM and investigations disabled.
- Synthetic replay measures deterministic pipeline behavior on fixtures. Live model quality, semantic retrieval quality and production security are outside its scope. V9 did not inspect credential stores or independently verify secret screening. [Evaluation contract](../evaluation/README.md)

All ten findings remain open or deferred. V9-01, V9-02 and V9-03 require remediation before Package 04 final closure. ENG-013 remains **OPEN** and Package 04 remains open. [Open findings register](PACKAGE_04_OPEN_FINDINGS_REGISTER.md)
