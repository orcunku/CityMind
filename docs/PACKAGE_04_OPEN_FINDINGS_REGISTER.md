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


## P04B.3 D1 and I1 retained findings

D1 design findings remain open. R1 implementation status is pending independent verification. Cross-references identify shared defects and are not additional unique findings.

| ID | Severity | Follow-up | Status |
|---|---|---|---|
| D1-01 | MEDIUM | Owner-approved compiler and tooling trust decision before I2. | OPEN |
| D1-02 | MEDIUM | Align interpreter and build parity before I3 acceptance. | OPEN |
| D1-03 | MEDIUM | Close the 122-identity CI selection gap before I5 acceptance. | OPEN |
| D1-04 | LOW | Verify Gemini-related distribution absence and legitimate Google namespace imports in I2/I3. | OPEN |
| D1-05 | LOW | Inventory undeclared evaluation dependencies and route evaluation egress through approved policy. | OPEN |
| D1-06 | INFORMATIONAL | Account for the mandatory ChromaDB closure and retain RISK-001. | OPEN |
| D1-07 | LOW | Budget the shared workspace, Docker and evidence device before serialized builds. | OPEN |
| D1-08 | LOW | Preserve original evidence, restrict local evidence permissions and document codespace-local durability. | OPEN |
| D1-09 | LOW | Approve security workflow scope and release-gate policy before I4. | OPEN |
| D1-10 | INFORMATIONAL | Verify container smoke DNS and external egress in I5. | OPEN |
| D1-11 | INFORMATIONAL | Define and verify reproducibility criteria for installed distributions and artifacts. | OPEN |
| D1-12 | INFORMATIONAL | Verify target wheel selection separately from allowed lock hashes. | OPEN |

| ID | Finding or cross-reference | R1 status |
|---|---|---|
| I1-TL-01 | Truncated original assignment. Delivery protocol now requires a final marker. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| I1-TL-02 | Outer invocation exit, tracked in A02. | See A02 |
| I1-TL-03 | Positive loopback transcript. | Pending R1 network verification |
| I1-TL-04 | Negative network controls, related to A04 and A14–A16. | Pending R1 network verification |
| I1-TL-05 | Central D1 registration. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| I1-TL-06 | Fixture coverage, related to A05 and A08. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| I1-TL-07 | Fixture identity, tracked in A01. | See A01 |
| A01 | Sealed run provenance and pre/post identities. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A02 | Sealed outcome and external process receipt. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A03 | Snapshot execution integrity. Trusted-account and TOCTOU limits remain. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A04 | Preflight, launch and payload phase. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A05 | Fixture identity accounting. V9-01 baseline remains open. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A06 | Allowlisted runner startup and payload environment. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A07 | Namespace distinct from caller, with possible inode reuse. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A08 | Interruption classification and ledger durability. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A09 | Producer and validator use the same module. | OPEN design limitation |
| A10 | Outcome verification separate from byte verification. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A11 | Worktree permissions and trusted-account boundary. | OPEN threat-model limitation |
| A12 | Historical originals lack capture time/tool identity. | OPEN historical limitation |
| A13 | Evidence root and historical permissions, related to D1-08. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A14 | Helper rejection diagnostics. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A15 | Network state before and after transition. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A16 | Offline loopback route removal. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| A17 | Invocation context and profile provenance. | IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION |
| I1-R1-TL-01 | Historical mode-0756 directories `p04b2-d0.S8c1VUPz`, `p04b2-i1.n71nLOml` and `p04b2-i2.GoXf5ots`. Related to D1-08 and A13. | OPEN for Owner review |

The first independent I1 audit capture and receipt (`p04b3-i1-audit.NUs6I4Cy` and `p04b3-i1-audit-receipt.HGi5oFbC`) remain REJECTED. The failed capture had unsafe modes and its benchmark checker crashed. The retry produced three additional runner bundles beyond the original approved count (`p04b3-i1-fixture.p1vewqkx`, `p04b3-i1-isolation.jctqhdy1` and `p04b3-i1-benchmark.5wym2ewg`). The Owner authorized recording the deviation. Historical authorization is unchanged.

V9-03 remains OPEN, V10A remains PARTIAL, ENG-013 and Package 04 remain OPEN, RISK-001 remains active, and production deployment is NOT APPROVED.

## P04B.3 I1 R1 final audit findings carried into R2

The final R1 independent audit recorded G7 as PASS and its verdict as REMEDIATION_REQUIRED. I1 technical acceptance remains blocked.

| Finding | Retained disposition |
|---|---|
| R1-N01 | MEDIUM, confirmed. The verifier accepted SC12, SC13, SC14 and SC17. Targeted remediation and independent verification are required. |
| R1-N02 | LOW, open. Original A13 remediation driver, exits and transcripts remain missing. |
| R1-N03 | LOW, open. Stale bytecode isolation is R2 scope. Broader interpreter and dependency provenance belongs to I2/I3. |
| R1-N04 | LOW, confirmed. I3 orphaned the runner and left an unsealed receipt. I4 orphaned the payload and left disposable state. |
| R1-N05 | INFO, open. The R1 `index_tree` field recorded the HEAD tree. |
| R1-N06 | INFO, open. R1 omitted synchronization of some payload streams, snapshots and directory entries. |
| R1-N07 | INFO, open. Historical directory ACL residuals remain. |
| R1-N08 | INFO, open. Fixture suite has synthetic coverage. R1 independently measured live interruption. |
| R1-N09 | Definitions supplied and used by the auditor. Formal Technical Lead closure is pending. |
| R1-N10 | INFO, open. Record historical authorization deviations without retroactive approval. |
| R1-N11 | INFO, open. R1 network route labels and exit 98 classification were incomplete. |
| R1-N12 | INFO, open. Preserve the historical scratch manifest without changing permissions. |
| R1-N13 | INFO, open. R1 receipts attested runner exits. The auditor observed the runner directly only in I3. |
| R1-N14 | INFO, open. `p04b3-i1-r1-independent-isolation-receipt.xumwsnc9` and `p04b3-i1-r1-independent-isolation.tmw4qexe` are unsealed, nonqualifying interruption artifacts. |
| R1-N15 | INFO, open. SC8 accepted an unjustified dependency skip as ordinary FAIL. |
| R1-N16 | INFO, open. The I1 auditor's route predicate was over-broad. N3 still required an actual default route in the helper log. The auditor corrected the predicate and a pytest identity-prefix defect before freezing the R1 final checker. |
| RO-01 | Preliminary scratchpad `r1-expected.sha256` was auditor-created and remains outside qualifying evidence. |
| RO-02 | The recovery harness plan file was outside the authorized validation artifacts. |
| A13 | R1 independently verified remediation with historical evidence gaps R1-N02 and R1-N07. Formal disposition remains pending. |

The initial I1 audit request was narrower than the executed harness, which launched fresh workloads. The initial capture and receipt remain rejected. The qualifying retry created three extra runner bundles, a separate historical authorization deviation. The Owner authorized recording the deviations. Historical authorization is unchanged.

Older P04B.2 report permissions observed as 0666 remain pending separate hygiene authorization. The Owner's R2 environment diagnostic at 0666 and repository/report directory modes of 0777 were also observed and preserved.

| Finding | Disposition |
|---|---|
| R2 operational resource limits | OPEN for P04C. The Owner accepted sampled operational resource enforcement for R2. Hard aggregate quota enforcement is deferred. This does not change the R2 byte, directory, disk-reserve or time limits. |

The R2 Owner compatibility attempt exited 1 before dispatch because the designated Python lacks native `os.pidfd_open` and `signal.pidfd_send_signal`. The two prior exit reports and both retained state roots are preserved. A second manual invocation exited 1 without a traceback. This was an execution deviation. Existing exit-report rejection is suspected and unconfirmed. The libc compatibility path requires Owner-context qualification before full validation.

## R2-OPT-C-001 — Direct runner checkpoint authentication

The independent security review assessed this finding as **Medium**. The direct
runner could create managed evidence prior to provenance checks. Removal of
the embedded HEAD pin would permit dispatch without an external checkpoint
comparison unless the direct entry point enforced the approved policy.

Amendment 01 provides runner policy authentication, pre-allocation checks for
the repository identity, executing tools and private state, and verifier binding
of the runner invocation to the approved policy path and digest. Independent
audit, separately released tests and successor qualification remain pending.
Historical semantic verification continues with each original verifier snapshot
and policy digest.

Track concurrent same-UID mutation and import-before-verify exposure in P04C,
including the interpreter, standard library and environment import surface.
Track stronger process visibility and retained-state ACL assurance with the
environment hardening work. Process clearance is a point-in-time observation.
Restart evidence leaves the exact historical deletion mechanism unresolved.
The one-time managed directory cap amendment reserves the successor slot and
preserves the 15 validation directories. Historical manifests and reports
remain preserved.

## R2-OPT-C-002 — Fixture identity inventory and correction release

Status `IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION`.

Consolidated Amendment 02 corrects real argument injection in the hermetic
entry-point definitions (F-01) and extends the deterministic fixture policy
inventory while preserving the original 46 identities and order (F-02).
The runbook records the current and post-successor directory counts, release
scope and retained state (F-03), the intentionally retained unsealed allocation
after pre-dispatch identity drift (F-06), and external policy output after
establishing clean commit X (F-07).

Independent static re-audit and separately authorized fixture collection and
execution remain pending. Keep the exit-7 fixture control, benchmark and
isolation contracts, and existing open P04C residuals.

## R2-RESUME-001 — Capability-root retained-state drift

Status `IMPLEMENTED_PENDING_INDEPENDENT_VERIFICATION`.

The independent Codex and Owner resume observations reported ENOENT for all
three historical paths in different execution contexts. The Owner approved
`ABSENT_ATTESTED` for the formerly retained capability root. Require exact
ENOENT from all three roots. Preserve prior reports and 20,480 historical
observed directory bytes (16,384 plus 4,096) separately from the zero-byte
current live charge. The disappearance mechanism remains unresolved.

The separately authorized successor must bind the updated disposition and
supporting report digests, including the Owner resume state verification,
and perform its existing process-reference checks, including references to
deleted paths. Qualification and independent verification remain pending.

### RISK-001 advisory refresh

The December 10, 2026 check of official PyPI release metadata found ChromaDB
1.5.9 as the latest published release, with no 1.6-or-newer candidates. The
OSV records for PYSEC-2026-311, PYSEC-2026-3814, PYSEC-2026-3815 and
PYSEC-2026-3813 each still end at `last_affected: 1.5.9` and provide no fixed
version. Keep the four CVE findings and the production release blocker open.
Do not add an audit suppression.

Sources are the [PyPI release](https://pypi.org/project/chromadb/) and OSV
records [PYSEC-2026-311](https://osv.dev/vulnerability/PYSEC-2026-311),
[PYSEC-2026-3814](https://osv.dev/vulnerability/PYSEC-2026-3814),
[PYSEC-2026-3815](https://osv.dev/vulnerability/PYSEC-2026-3815), and
[PYSEC-2026-3813](https://osv.dev/vulnerability/PYSEC-2026-3813).

### Completion 04 local validation status

- V9-01, V9-02 and D1-03 are implemented locally and pending independent and
  hosted validation. Clean installs used the committed Linux amd64 CPython
  3.12.16 profiles and distinct runtime, test and tooling wheel selections.
  The locked offline regression preserved the approved 5,054 identities.
- V9-05 removed the stale Gemini audit metadata value in the local development
  candidate. V9-06 now includes a real Groq provider constructor and a Google
  namespace allowlist for protobuf and its native backing library. Both
  dispositions remain pending independent review.
- V9-09 has configured SQLite readiness and authenticated API smoke coverage
  in the local images. The smoke run exercised API and dashboard readiness,
  authorization and audit output under the reviewed container controls.
- V9-03, the prior I1 audit findings, and the P04C cancellation, egress and
  stronger resource enforcement findings remain open. The Owner approved the
  exact audit metadata and historical parent ACL. Independent I1 review and
  execution gates remain outstanding.
- The image scans also reported Debian Bookworm OS findings on both approved
  base derivatives. The dependency and image gates remain active. Track and
  independently verify any base-derived patch set before production approval.

### Resume 09 local implementation and remaining acceptance evidence

| Finding | Disposition |
|---|---|
| NF-01, NF-05, NF-08, NF-10 | Sample PID namespace members and task descriptor tables, reject incomplete leader/mapping views, validate marker leaves without following links, and verify hard and soft worker limits. Host contracts supplement runtime qualification. |
| NF-02, NF-03, NF-04 | Limit worker allocation modes, socket families and kernel interfaces. Refuse overlay scratch mappings. Recheck supported AMD64/libseccomp behavior and the 96 ordered fixtures in the gated environment. |
| NF-06, NF-07 | Retain deadlines. Check non-qualifying timing before release, including four Q7 windows. |
| NF-09, NF-11 | Mount scoped successor directories and the exact frozen audit path. Dependency and system mounts remain read-only. Short-lived allocations and non-file resource use remain outside sampled storage coverage. |
| NF-12 | Observe failures in the owned completion stream handler and logging call. Emit a fixed stderr diagnostic and latch a process-local signal. Response and request context remain independent of completion logging. A lost event is never recreated. |
| NF-13, NF-14 | Remove default registry wheel installation and enforce the approved OCI base in the verified build entry point. The signed Debian package inputs, rebuilt images and strict scans are outstanding. |
| NF-15 | Public publisher and dependency evidence supports the intentional meteorjson transition. Locked artifact validation and the eight ChromaDB/orjson acceptance blockers remain in force. |
| NF-17 | Containers disable dotenv. Local startup continues to support dotenv for existing workflows, with process environment taking precedence. |
| I1SR-04, I1SR-08, I1SR-17 | Deterministic host contracts cover task-only descriptor observation, dead leader refusal, overlay refusal, unavailable mapped-only metadata and inode deduplication. Exact mapped-only attribution, complete runtime and independent review remain open. |
| Other I1SR findings | Carry forward each Resume 08 disposition and its required runtime or independent evidence. The accepted I1SR-15 instrumentation scope remains in effect. |

The 04A audit has no standalone definition for NF-16. Retain the gap as an
audit-reference discrepancy pending confirmation by the Lead Architect.

### Resume 09 final source pass

The restart audit and the continuity audit assign different numbers to
related findings. The topic and audit name identify each disposition below.

| Scope | Current status | Remaining evidence |
|---|---|---|
| Restart F-01–02 and continuity F-01, Debian context and epoch | IMPLEMENTED_RUNTIME_VERIFICATION_PENDING | Offline tests check context membership and all 16 package identities and Debian version ordering. Obtain the actual archive bytes and verify both BuildKit builds. |
| Both audits F-03–04, build acceptance | IMPLEMENTED_RUNTIME_VERIFICATION_PENDING | Explicit acceptance mode binds a Git snapshot, approved base ancestry, loaded image identity, exact closure and the live package inventory. Hosted CI labels its baseline build and scan. |
| Restart F-05–11 and continuity F-05–07, archive and installer controls | IMPLEMENTED_RUNTIME_VERIFICATION_PENDING | Recheck named-context resolution with an egress-disabled builder, staged archive ownership and APT/dpkg behavior on the genuine base. |
| Continuity F-08–12, exact accounting | OPEN_TECHNICAL_DEFECT | The mapped-only host contract checks the result dictated by capability. Exact accounting under asynchronous file and process activity still needs a reviewed design and equivalent workload. Existing refusal remains active. |
| Continuity F-13, F-16, embedded Chroma application controls | IMPLEMENTED_RUNTIME_VERIFICATION_PENDING | Host tests exercise raw configuration and schema rejection and recheck CityMind's source-type scope. Verify locked execution and persistence ownership during deployment. |
| Continuity F-14–15 and NF-15, dependency and lineage | BLOCKED_EXTERNAL_DEPENDENCY | All eight advisories require authenticated fixes. Verify meteorjson source lineage and wheel attestations, and reconcile LangSmith and LangGraph SDK metadata before adoption. |
| Continuity F-17–18, current security scans and qualification | BLOCKED_OWNER_AUTHORIZATION | The expanded host Bandit scan requires triage. Run locked static, secret, dependency and image gates and obtain independently observed Q4/Q7 timing evidence before qualification. |
| Restart F-13 and continuity F-19, report directory permissions | BLOCKED_OWNER_AUTHORIZATION | Review ownership, ACLs and durability without rewriting historical receipts. |
| Restart F-14 and continuity F-20, frozen source identity | VERIFIED | Exact HEAD, tree, index SHA-256 and canonical tracked-filesystem SHA-256 match. Use the complete tree ID `10038f1324e8a2e839c67b9517315868ca3c9fbc`. |
| Continuity F-21–23, evidence residue, file modes and backup | IMPLEMENTED_RUNTIME_VERIFICATION_PENDING | Preserve old residue without promoting it into verified evidence. New recovery manifests include a Git mode inventory. Obtain a separately authorized durable copy when approved. |
