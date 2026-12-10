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
