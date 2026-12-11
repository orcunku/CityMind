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
| Resource control | Preserve 60/300/600 seconds for collection/execution/global, the 64 MiB dynamic envelope, 8 MiB hard child regular-file cap and 3 GiB reserve. Enforce bounded scratch and cgroup limits. Retain exact controlled observations and report inaccessible mapped-only inodes separately. Run Q1–Q9 in one approved 150-second envelope with no automatic retries. |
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

## Q1 through Q9 acceptance and evidence

These rows preserve the independent preimplementation matrix. The Owner
observes the actual process exit and elapsed time. The configured aggregate
is 150 seconds with zero retries. A case that loses identity or exceeds its
bound fails and retains bounded evidence.

| Case | Required future runtime evidence | Candidate location |
| --- | --- | --- |
| Q1 | Independently observed combined user, PID, network and mount boundaries, maps, private proc, and offline IPv4/IPv6 conditions. Writable scratch, disposable read-only create/open denial, alias/link restrictions, dropped authority and unchanged sentinel identity. Child and launcher exit zero and namespace teardown. Authoritative limit 15 s. | `containment.prepare_root`, `containment.offline`, `synthetic.test_boundary`, Q1 block in `synthetic.main`, and `runner.run_phase`. |
| Q2 | Separate child exit 0 and 7, with verified launcher/PID 1 waits and no surviving sentinel writer. Failing worker produces terminal non-success. Shared cap 12 s. | Q2 cases in `runner.qualify`, exact child and launcher statuses in `runner.run_phase`, and `synthetic.leave_descendant`. |
| Q3 | Synthetic pytest collection blocks. The actual stage gate denies execution. The forbidden dispatch and fixture execution markers are absent. COLLECTION_TIMEOUT, observed abort status, launcher reap and PID 1 termination. Limit 10 s. | `runner.qualification_deadline`, `runner.run_stages`, `runner.require_phase_active` and `runner.teardown_phase`. |
| Q4 | Synthetic collection ledger is accepted, order and effective configuration feed the actual execution gate, and execution blocks. EXECUTION_TIMEOUT, actual abort status, verified namespace teardown and no success record for execution. Limit 10 s. | `runner.qualification_deadline`, `runner.ledger`, `runner.run_stages` and structured phase failure in `runner.run_phase`. |
| Q5 | A synthetic new session and double-fork descendant are observed, all retained descendant pidfds terminate and the launcher reaps. Unreliable membership fails. Limit 12 s. | `synthetic.leave_descendant` and retained descendant pidfds in `runner.run_phase`. |
| Q6 | Two distinct cases kill verified namespace PID 1 or the verified launcher. Preserve signal path, actual launcher status and teardown of init and recorded descendants. Shared cap 16 s. | Q6 cases in `runner.qualify` and guarded signal and wait paths in `runner.run_phase`. |
| Q7 | Guardian and observer death before and after permit. Before-permit cases grant no permit. During-execution cases establish worker and descendant admission. The independent survivor observes actual waits and terminal handles or records missing evidence. Cap 18 s across four windows. | `runner.qualification_death`, `runner.arm_death_probe`, `runner.receive_death_probe`, and production observer-loss and failure publication paths. |
| Q8 | Controlled hard-link aliases, a deleted-open inode and hard per-file extension refusal. Count one inode and exact logical/allocated bytes, distinguish resource, cleanup and publication failures, and verify teardown. Authoritative limit 16 s. | `synthetic.sample_files`, `runner.Storage.sample`, `runner.account_deleted_mappings` and separate host cleanup/publication refusal contracts. |
| Q9 | Native pytest autoload with approved plugin identities, late registration detection, exact ordered items and passing phase ledger. Reject missing inventory, reordered items, deselection, warnings, collection errors, skip, xfail and xpass. The real 96-item collection check remains separately authorized. Limit 20 s. | `test_contract.test_native_plugin_gates_exact_collection_and_execution`, `evidence_plugin.Workload` and `runner.ledger`. |

Root and bind mounts retain private propagation, the no-writable-alias
policy, restricted proc and dev exposure and prevention of regained mount
authority. The additional Q1 probe uses disposable scratch and a read-only
bind. Historical audit and evidence files are outside write probes.

The sampled high-water observations report logical and allocated values,
deduplicated by device and inode, for attributable objects. The worker filter
denies the existing Unix descriptor-transfer entry points. The bounded
scratch and cgroup checks described below establish the independent hard
envelope required when map_files denies metadata for a deleted inode. An
unavailable mapping inventory or unverified scratch device still fails
closed.

The candidate schedules paired Q2 and Q6 windows within their original caps,
shares Q7's 18-second envelope, and uses the authoritative 20-second Q9 cap.
The resulting nominal case caps sum to 122 seconds. Actual namespace timing,
including pre-dispatch inventory authentication and teardown, remains an
independent qualification requirement.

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

## Resume 09 successor execution binding

The authenticated execution inventory binds the Owner-approved successor path
`/home/codespace/citymind-p04-successor`, its clean commit and tree, tracked
file count, complete SHA-256 source manifest, the bootstrap path and digest,
and the exact worker source mounts. The separate historical checkout snapshot
continues to identify `/workspaces/CityMind`. The latter contributes the
existing read-only workload interpreter and exact audit file to the namespace.
Only the successor's `src`, `tests` and `scripts` directories are mounted from
source. Git metadata, checkpoint files and historical report directories are
outside the worker mount set. The reviewed interpreter base, system tree and
loader cache are still available read-only. Independent pinning and actual
workload equivalence remain required.

The Owner approved bounded qualification scratch subject to kernel,
workload-equivalence and release verification. The implementation uses a
48 MiB, 4,096-inode phase-private tmpfs with 2 MiB bounded trusted staging,
12 MiB bounded protected evidence and at most 2 MiB buffered worker output.
The guardian verifies the scratch directory descriptor supplied by the
authenticated namespace init against its mount ID, device, private
propagation, flags and counters before permitting the worker. The existing
8 MiB per-file extension limit remains in force.

The authentic release must designate an Owner-delegated cgroup v2 parent in
`containment: {"version": 1, "cgroup_parent": "..."}`. The parent must
already have the memory and pids controllers delegated, and phase leaves
enforce 2 GiB memory, zero swap and 256 tasks. The guardian verifies
membership and limit events before success, checks that the phase leaf
drains after worker and launcher termination, removes it and releases the
scratch descriptor. Qualification and independent acceptance receipts bind
the same containment policy. Releases without that policy cannot execute.
`scripts/p04_harness/test_delegated_limits.py` opens disposable leaves only
under an explicitly approved writable parent and checks actual memory OOM
and PID limit events. Perform this non-qualifying test before release.

The implementation retains named, hard-linked and deleted-open exact
observations and measures mapped-only inodes when metadata is readable. An
access-denied mapped-only inode on the independently verified scratch device
is reported as opaque. Exact EOF, logical bytes, allocated blocks and
ownership of those opaque inodes are not recoverable from filesystem
counters. Sparse logical totals may exceed physical allocation. Missing
containment evidence, unknown membership or failed cleanup still fails
closed. The revised contract cannot qualify until real host, workload
comparisons, timeout and independent approval gates pass.

The implementation applies internal 12-second caps to Q1 and Q8. The
authoritative 15- and 16-second limits and single 150-second envelope are
unchanged. Check the tighter Q4 and Q7 scheduling windows with a separately
authorized non-qualifying measurement before the independent release.
