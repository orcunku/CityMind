# Package 04 open findings register

Date: 2026-12-09

This register tracks the ten findings from V9 §10–12 for the audited P04B.2-I4 checkpoint. Source references below identify sections of the original V9 report and files at that checkpoint. The private V9 report is available under `.local-reports/` and in the preserved audit bundle identified in the [I4 acceptance record](PACKAGE_04B_2_I4_ACCEPTANCE.md). The existing [dependency security risk register](../reports/security/dependency_risk_register.md) tracks its own scanner findings.

All ten findings are non-blocking for I4. V9-01, V9-02 and V9-03 require remediation before Package 04 final closure. ENG-013 remains **OPEN**. Package 04 remains open. The Project Owner explicitly approved technical acceptance of P04B.2-I4 with these findings on 2026-12-09.

## V9-01 — MEDIUM — Clean installation without Gemini SDK unverified

- **Assignment and status.** 04B.3 / hosted CI. **OPEN**. Non-blocking for I4. Required for Package 04 final closure.
- **Evidence.** V9 §7.1–7.5 and §10, `requirements.txt`, `tests/unit/test_llm_provider_isolation.py` and Owner `dependency-startup/dependency-inventory.log`. The current environment contains google-genai 3.6.1 and was used for Owner and auditor runs. The import-denial probe patches Groq construction. The embedding stack still depends on HTTPX2.
- **Reachability and impact.** A clean install may expose undiscovered import or packaging dependencies. Supported runtime paths isolate Gemini.
- **Existing mitigations.** The SDK is omitted from standard requirements, the focused import guard passes, and the archive stays outside runtime images.
- **Remediation and acceptance criteria.** Install both standard requirement sets in a fresh environment and verify the SDK is absent. Preserve evidence of a passing full regression, service startup smoke and successful API and dashboard Docker builds. Record hosted CI results for the clean-install proof.

## V9-02 — MEDIUM — Dependency locking, transitive pins and hashes incomplete

- **Assignment and status.** 04B.3. **OPEN**. Non-blocking for I4. Required for Package 04 final closure.
- **Evidence.** V9 §7.5 and §10, `requirements.txt`, `requirements-dashboard.txt` and `src/citymind/network/bound_transport.py`. Requirements lack complete pins and hashes. The transport relies on HTTPX and HTTPCore behavior and HTTPCore internals. Pytest is in the API runtime requirements.
- **Reachability and impact.** Fresh dependency resolution can affect transport behavior and create reproducibility and provenance gaps.
- **Existing mitigations.** Selected packages are pinned, the Dockerfiles specify dependency consistency checks, and the security workflow specifies dependency auditing.
- **Remediation and acceptance criteria.** Produce hash-verified locks covering direct and transitive dependencies, explicitly pin HTTPX and HTTPCore, and move pytest to development requirements. Demonstrate a reproducible clean installation and passing transport validation with the locked set.

## V9-03 — LOW — Evidence driver scripts and execution records incomplete

- **Assignment and status.** Owner / evidence engineering. **OPEN**. Non-blocking for I4. Required for Package 04 final closure.
- **Original V9 evidence.** V9 §9.1 and §10, Owner `scripts.sha256`, `run.sh`, `benchmark/commands.log` and `dependency-startup/startup-execution/`. The four hashed scripts leave gaps for full regression, benchmarks, validators, dependency inventory and startup. Exact validator invocations and the startup working directory are missing. The startup script is unhashed.
- **V10A addition.** V10A §9 records that the independent V9 run did not preserve an original runner script, command ledger or exit-code ledger file. These historical artifacts remain missing. V10A evidence preservation remains **PARTIAL**.
- **Reachability and impact.** Reviewers cannot fully associate every historical run with a verified driver and execution record.
- **Existing mitigations.** Owner ledgers and available script hashes, independent reproduction of headline results and matching benchmark digests provide corroboration. V10A preserved the surviving original independent result artifacts.
- **Remediation and acceptance criteria.** In a new authorized evidence cycle, preserve and hash all exact drivers before running, record working directories and sanitized command lines, capture stdout, stderr and actual exit codes, and log benchmark producers and validators separately. Require a verified manifest and independently reviewable provenance for Owner and independent runs. Keep missing historical evidence explicitly missing.

## V9-04 — LOW — Unsupported configuration rejected only where the loader is called

- **Assignment and status.** 04C. **OPEN**. Non-blocking for I4.
- **Evidence.** V9 §4.1, §7.6 and §10, `src/citymind/llm/config.py`, `src/citymind/main.py` and `src/citymind/api/routers/investigations.py`. Runtime entry points do not call the loader. API investigations supply no provider.
- **Reachability and impact.** An unsupported setting can go unnoticed at startup. Provider construction remains gated by centralized validation.
- **Existing mitigations.** The loader and factory reject unsupported selections when called. The archive documents the entry-point boundary.
- **Remediation and acceptance criteria.** Review the optional startup validation change in 04C. If adopted, demonstrate early, clear rejection of unsupported settings on covered entry points while preserving normal disabled startup.

## V9-05 — LOW — Stale Gemini audit metadata allowlist entry

- **Assignment and status.** Package 04 consolidation. **OPEN**. Non-blocking for I4.
- **Evidence.** V9 §4.5 and §10, `src/citymind/audit/metadata.py`. The provider metadata allowlist still admits the Gemini label.
- **Reachability and impact.** A future emitter could label an audit event with a dormant provider, affecting audit metadata accuracy.
- **Existing mitigations.** The allowlist is strict and V9 identified no current emitter of the label.
- **Remediation and acceptance criteria.** Remove the stale value and verify audit metadata validation still accepts supported values and excludes Gemini.

## V9-06 — LOW — Provider isolation test weaknesses

- **Assignment and status.** Package 04 consolidation. **OPEN**. Non-blocking for I4.
- **Evidence.** V9 §6.4 and §10, `tests/unit/test_llm_provider_isolation.py`. The guard misses the wider Google namespace, Groq construction is patched, and the legacy stub test has a redundant Groq parameter.
- **Reachability and impact.** A future import or constructor regression could escape the probe.
- **Existing mitigations.** Source review found no active imports, and configuration and factory rejection tests provide additional coverage.
- **Remediation and acceptance criteria.** Guard `google` and `google.*` with any required narrow exception documented. Verify actual offline Groq construction under the guard, and remove redundant parametrization while retaining legacy rejection checks.

## V9-07 — INFORMATIONAL — Outbound paths outside the approved transport

- **Assignment and status.** 04B.3 / 04C. **DEFERRED**. Non-blocking for I4.
- **Evidence.** V9 §5.4 and §10, `src/citymind/observability/client.py`, `src/citymind/memory/vector_store.py`, `src/citymind/memory/semantic_store.py` and the Hugging Face dependency in `requirements.txt`.
- **Reachability and impact.** When active, Langfuse/OTel, Chroma telemetry and Hugging Face model downloads can use separate HTTP stacks outside the approved transport boundary. These paths predate I4.
- **Existing mitigations.** Observability defaults off. Offline and telemetry controls are available and were used in validation.
- **Remediation and acceptance criteria.** Inventory and constrain each path or make it explicitly opt-in. Document the default and opt-in behavior and verify egress controls for both.

## V9-08 — INFORMATIONAL — Bound transport residual risks and synchronous cancellation

- **Assignment and status.** 04C. **DEFERRED**. Non-blocking for I4.
- **Evidence.** V9 §5.2, §5.5–5.6 and §10, `src/citymind/network/bound_transport.py` and `tests/unit/test_groq_bound_tcp.py`. The transport uses certifi without revocation checks, the system resolver, at most three approved endpoints and synchronous I/O.
- **Reachability and impact.** Trust, resolver and endpoint choices affect availability and trust policy. A cancelled async caller cannot interrupt an in-progress synchronous socket operation.
- **Existing mitigations.** Address approval, numeric dialing with peer checks, hostname-verified TLS, proxy and redirect restrictions, framing and size limits, total deadlines and forced connection cleanup bound the exposure.
- **Remediation and acceptance criteria.** Record decisions on trust and revocation, resolver and endpoint behavior, and cancellation and thread lifetime. Verify the approved cancellation or deadline behavior and resource cleanup under the chosen policy.

## V9-09 — INFORMATIONAL — Readiness and authenticated startup coverage limits

- **Assignment and status.** 04C. **DEFERRED**. Non-blocking for I4.
- **Evidence.** V9 §7.6 and §10, `src/citymind/api/routers/health.py` and Owner `dependency-startup/startup-execution/result.log`. Readiness checks only data directory access and initialization. Smoke ran with LLM and investigations disabled and did not exercise authentication.
- **Reachability and impact.** A service can report ready while an untested dependency or authenticated operation is unavailable.
- **Existing mitigations.** Owner smoke verified FastAPI health and readiness, Streamlit health and graceful shutdown within the documented scope.
- **Remediation and acceptance criteria.** Define readiness dependencies, deepen the checks and prove readiness responds to relevant dependency failure. Record successful authenticated startup smoke on the approved routes.

## V9-10 — INFORMATIONAL — Synthetic benchmark scope

- **Assignment and status.** Package 05. **DEFERRED**. Non-blocking for I4.
- **Evidence.** V9 §8 and §10, `src/citymind/agents/offline_replay.py`, `src/citymind/evaluation/package03.py` and the [evaluation contract](../evaluation/README.md).
- **Reachability and impact.** The 46 cases exercise deterministic replay. Live model quality, semantic retrieval quality and production security remain outside this evidence.
- **Existing mitigations.** Type-enforced fixtures, pinned dataset, output validator and the historical digest constrain replay claims.
- **Remediation and acceptance criteria.** No I4 remediation is required. Package 05 must define evaluation governance, approve any live evaluation, and record its scope, measures and evidence before using it to support live quality claims.
