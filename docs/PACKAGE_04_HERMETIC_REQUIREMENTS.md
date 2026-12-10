# Package 04 hermetic validation requirements

The original HP-01 through HP-09 labels could not be authenticated. This register uses new descriptive names. Its sources are ADR-P04B3-001, the Package 04 evidence runbook, the engineering protocol, the Owner directive, and the authenticated I1 R2 preimplementation and re-audit reports. Label replacement changes no release, evidence, or acceptance predicates.

| Requirement | Acceptance evidence |
| --- | --- |
| Release authority | Owner supplies external independently pinned qualification, fixture and successor inputs. Verify code and input digests before each action. Preserve the clean-checkpoint and independent observation requirements. |
| Historical continuity | Verify frozen predecessor pins, all sealed payloads and inventories, actual index consistency, three named retained-state dispositions and Owner-context process clearance. Preserve historical permissions, records and directory reservations. |
| Protected audit identity | Verify the externally dispositioned file identity, mode, owner, link count, size, timestamps and SHA-256 using byte reads. Never change or display audit content. Kernel denies writes and aliases, including via mount and namespace paths. |
| Process ownership | In C2, require exact user/PID/network/mount identity, namespace PID 1, guarded worker admission, stable wait handles and terminal teardown. Prove normal and crash paths, including launcher, guardian and observer death. C1 and C3 retain their separate prerequisites. |
| Worker confinement | Verify locked read-only dependencies, scoped writable storage, dropped authority and inherited descriptor allowlist. Verify loopback-down/no-route offline predicates for the hermetic workload. |
| Workload equivalence | Pin the full bounded interpreter dependency inventory and effective runtime pytest plugin origins and configuration. Preserve normal approved autoload and invocation. Collect exactly the 46 original and 50 added identities, then compare the ordered real execution against collection. Reject skipped, changed, duplicated, failed and xfailed/xpassed items. |
| Terminal integrity | Compare actual outer wait, launcher/init and worker waits, privilege and timeout state, structured ledger and artifact digests. Only accept after all boundary teardown and cleanup predicates pass. Publish exclusively and preserve failure evidence. |
| Resource control | Preserve 60/300/600 seconds for collection/execution/global, 64 MiB sampled nominally every 0.2 s, 8 MiB hard child regular-file cap and 3 GiB reserve. Attribute logical, allocated, and deleted-open bytes, including staging and supervisor output. Run Q1–Q9 in one approved 150-second envelope with no automatic retries. |
| Full R2 limits and final certification | Preserve 1,620 s, 30 MiB persistent, 500 MiB transient, 8 MiB per file, 23 R2 and 86 adjusted directories. Reserve one successor and fifteen validation directories. Only independent Claude Code audit and Owner acceptance can close Package 04. |

## Runtime behavior in the follow-on candidate

The public readiness endpoint checks the configured incident storage parent and
performs a bounded, read-only SQLite schema query when the database exists.
An absent database is available when it can be initialized under the configured
parent. A malformed or incompatible store returns 503. Readiness does not call
a provider, initialize the database or require a configured external service.

The API body deadline is 10 seconds for the entire buffered body. It does not
restart after a chunk. A deadline reached before a complete request returns 408
and does not invoke application dispatch. The existing byte limit and client
disconnect handling still apply.

Embedded Chroma operations close the owned client after both success and
failure. The collection-returning interfaces attach client ownership to the
returned collection and release it on finalization. Client open and close
transitions are serialized because Chroma shares a per-path system. Local
storage correctness does not remediate RISK-001.

Synchronous provider cancellation remains cooperative. The async graph
supervises its worker until actual completion. The runtime budget signals
cancellation at the existing checkpoints, and the bound transport limits
each socket operation to the remaining deadline. A running Python thread
cannot be forcibly killed through task cancellation. The current network
trust and DNS limitations remain tracked under V9-08.

## Q3, Q4 and Q7 production control requirements

These rows restore the case predicates from the independent I1 R2
preimplementation matrix, section 11. The other cases retain their existing
acceptance criteria and the entire qualification retains its 150-second limit
and zero automatic retries.

| Case | Required later runtime observation | Implementation |
| --- | --- | --- |
| Q3, at most 10 seconds | Synthetic pytest collection enters the blocking module before the deadline. The production stage gate refuses execution. The forbidden dispatch marker and the fixture execution marker are absent. Observe COLLECTION_TIMEOUT, launcher nonzero wait, PID 1 termination on its pidfd, and structured non-success. | `runner.py:371`, `:378`, `:452` and `:1046` run and classify the phase, record both markers and carry the failure through the production stage loop at `:788`. |
| Q4, at most 10 seconds | Synthetic pytest collection completes and passes the ledger check. Its ordered item identity and configuration feed execution. Observe the execution marker, EXECUTION_TIMEOUT, launcher nonzero wait, PID 1 termination and no success record for the blocked phase. | `runner.py:452`, `:665`, `:788` and `:1046` stage the fixture, validate and pass collection state, and accept only observed execution timeout and teardown. |
| Q7, at most 18 seconds across four windows | Kill the bound guardian or the actual lifecycle observer before and after the permit, with the independent controller alive. Before-permit cases show no permit. After-permit cases observe the started worker and descendant. Observe PID 1 and descendant termination, real guardian and launcher waits or explicit missing observation, and a surviving-controller non-success record. | `runner.py:407`, `:425`, `:832`, `:838`, `:856` and `:948` transfer and validate live pidfds, share observer dispatch and phase-loss handling with production, and retain actual wait evidence. |

The tests in `scripts/p04_harness/test_control_paths.py` run only on the host.
They use ordinary child processes for pidfds and reap observations and mock
phase workloads for gate and publication assertions. The authenticated release,
kernel namespace observation and actual 150-second runtime measurement remain
independent qualification requirements.

## Completion 06B release and runtime input binding

Schema 2 replaces the rejected schema 1 format for this candidate. The external
Owner pins the descriptor's exact SHA-256. All purposes require an exact source
map, an integer expiry, a canonical authorized output path, the frozen checkout
snapshot, and an `execution` object containing `inventory_schema: 2`,
`inventory_sha256`, `network_preflight_sha256` and
`historical_helper_sha256`. Qualification additionally permits only the
150-second duration. Configuration authorizes only collection with discovery.
Fixture releases require independently pinned configuration for collection and
execution, the ordered 96-item inventory, accepted audit metadata and ACL,
historical dependency pin, independent qualification receipt path and digest,
and the exact qualification release SHA-256. No viable external descriptor is
part of this change.

A schema-2 receipt must bind the same source, checkout, execution and
qualification release identities as the qualification observation. The fixture
guardian rebuilds the successor inventory once before dispatch and compares its
canonical digest with the fixture release. The receipt and current execution
inputs must agree even if the application sources match. PID, namespace and
mount IDs remain observations scoped to an individual run.

The Owner's independently pinned system Python and bootstrap authenticate the
outer runner bytes before compiling them. Namespace re-execution uses a
write-sealed descriptor and verifies its digest before compiling it. The network
preflight shell reads a sealed descriptor after pivot. Baseline, containment
and verifier modules are compiled from the verified bytes. Read-only mount
sources are compared before bind, after bind and after pivot. Plugin and
synthetic Python sources are rechecked in the read-only view before permit and
keep the original module paths. Those paths, Python runtime libraries and
native interpreter and library paths remain subject to the Owner's host
quiescence and the trusted frozen-workload assumption. Read-only binds prevent
namespace-side writes. They do not prevent an authorized host mutation of the
underlying files. A hostile root, same-UID host actor and hostile in-process
fixture are outside the claim.

The standalone verifier derives the workload base from the frozen venv config,
validates system Python's isolated import roots, records the workload stdlib,
venv site and workspace import roots, and prohibits executable .pth processing
by requiring absence. It records libc loader cache entries, aliases, ELF
interpreters, dynamic dependency names and bounded search candidates without
launching the inspected programs. Ambiguous or unresolved edges fail closed.
It covers normal package loads from the trusted reviewed code and authenticated
roots. This is a conservative static inventory and does not discover arbitrary
runtime dlopen calls or establish actual namespace loader behavior. Outer
bootstrap identity and later runtime review remain independent prerequisites.
