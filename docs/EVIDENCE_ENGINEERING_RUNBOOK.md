# CityMind offline evidence runbook

## Scope and separation

The I1 runner wraps approved offline profiles using the existing Python environment. The Project Owner and independent auditor run the same reviewed source separately. Each invocation creates a distinct mode-700 directory under `/workspaces/citymind-reports/evidence/` with mode-600 files. This root is local to the codespace and shares workspace and Docker capacity. It survives ordinary process shutdown and reboot. The Owner controls any separately approved export before codespace deletion. A local manifest authenticates neither the historical source nor the person who ran a gate.

## Historical R1 invocations

The commands below describe R1 captures. Current R2 tooling requires an external candidate or approved policy and its pinned digest.

From the repository root, use the approved checkpoint, empty index, existing CPython 3.12.3 environment and at least 3 GiB of workspace headroom. The private evidence root must belong to the invoking UID/GID, have mode 0700 and have no POSIX ACL. The parent must also be private. Use a separate invocation and `--context independent` for the independent audit.

```bash
env -i PATH=/usr/bin:/bin LC_ALL=C .venv-multiprovider/bin/python -EB scripts/evidence/validate_r1.py fixture --context owner
env -i PATH=/usr/bin:/bin LC_ALL=C .venv-multiprovider/bin/python -EB scripts/evidence/validate_r1.py isolation --context owner
env -i PATH=/usr/bin:/bin LC_ALL=C .venv-multiprovider/bin/python -EB scripts/evidence/validate_r1.py benchmark --context owner
env -i PATH=/usr/bin:/bin LC_ALL=C .venv-multiprovider/bin/python -EB scripts/evidence/validate_r1.py network --context owner
.venv-multiprovider/bin/python -EB scripts/evidence/verify_manifest.py /absolute/path/to/bundle
.venv-multiprovider/bin/python -EB scripts/evidence/verify_outcome.py /absolute/path/to/bundle /absolute/path/to/receipt
```

The enclosing driver snapshots tools, executes the runner snapshot, captures separate streams, and stores the observed runner exit and final bundle manifest digest in a separately sealed receipt. The fixture's intentional exit 7 remains a sealed FAIL with a dependent SKIPPED step. The verifier recognizes the expected failure contract separately. A missing manifest marks an incomplete capture. SIGINT and SIGTERM during payload execution can seal an INTERRUPTED result. SIGKILL, power loss or interruption during setup or sealing can leave incomplete evidence. Ledgers are flushed and fsynced.

Per-run provenance pins the repository checkpoint, index, 415-file baseline, candidates, interpreter, native helpers and benchmark input digests before and after payloads. Application payloads execute from the verified worktree. A trusted local account and reviewed payloads remain part of the threat model. Snapshotting and pre/post hashing leave time-of-check/time-of-use windows and supply no cryptographic execution authenticity. Benchmark production and validation are separate processes using the same module. Scope fixture identity accounting to `tests/evidence`, outside the 5,054 accepted original identities and the CI unit selection. Add only its locally collected distinct identities when reporting a broad collection estimate.

Each payload namespace differs from the invoking namespace. Inode IDs may recur. Offline mode lowers loopback and checks routes after transition. The kernel can remove defaults associated with loopback as it goes down, as N3b exercises. Loopback mode checks default routes and verifies real IPv4 and IPv6 loopback. Logs identify preflight rejection or readiness separately from the executable's exit. Payload HOME, databases, caches and working files remain disposable and outside the sealed evidence.

Keep failed captures and receipts intact. The original independent audit attempt remains REJECTED after historical permission repair, and V10A historical V9 evidence remains PARTIAL. The independent re-audit must produce a separate invocation, directory and manifest.

## D1 finding tracking

The design is accepted for staged implementation with all findings retained. This table records the original severities and relevant follow-up. No finding is closed by I1.

| ID | Severity | Follow-up |
|---|---|---|
| D1-01 | MEDIUM | Owner-approved compiler and tooling trust decision before I2. |
| D1-02 | MEDIUM | Align interpreter and build parity before I3 acceptance. |
| D1-03 | MEDIUM | Close the 122-identity CI selection gap before I5 acceptance. |
| D1-04 | LOW | Verify Gemini-related distribution absence and legitimate Google namespace imports in I2/I3. |
| D1-05 | LOW | Inventory undeclared evaluation dependencies and route evaluation egress through approved policy. |
| D1-06 | INFORMATIONAL | Account for the mandatory ChromaDB closure and retain RISK-001. |
| D1-07 | LOW | Budget the shared workspace, Docker and evidence device before serialized builds. |
| D1-08 | LOW | Preserve original evidence, restrict local evidence permissions and document codespace-local durability. |
| D1-09 | LOW | Approve security workflow scope and release-gate policy before I4. |
| D1-10 | INFORMATIONAL | Verify container smoke DNS and external egress in I5. |
| D1-11 | INFORMATIONAL | Define and verify reproducibility criteria for installed distributions and artifacts. |
| D1-12 | INFORMATIONAL | Verify target wheel selection separately from allowed lock hashes. |

## R2 evidence boundaries

Use the accepted checkpoint and preserve the original baseline manifest. Verify the empty staged diff independently of the HEAD tree. Keep the approved procedure policy outside the examined bundle and pin its digest in the invocation. A SHA-256 manifest establishes byte integrity relative to that digest. The same-account replacement threat and time-of-check windows remain.

Synchronize finished files before publishing the terminal manifest, then synchronize the directory and verify the inventory. Synchronization failures block qualification. An abrupt shutdown can leave partial files or metadata, depending on filesystem and storage guarantees. Preserve partial evidence and never reseal an existing bundle.

Linux lifecycle supervision depends on procfs identity, pidfds and child subreaping. An enclosing process can observe its child exit. A receipt writer's future exit requires an external observer. Cleanup depends on a surviving supervisor and functioning host. A host crash or simultaneous loss of the supervisors can leave partial evidence.


Use the exact reviewed Owner handoff invocation for the successor. Its enclosing command runs in a newly created network namespace with no external interfaces or routes. Payloads retain their nested preflight checks. The Owner capability preflight is contextual input. The nested transition and lifecycle outcomes still require the one authorized validation sequence.

A single network receipt also retains enclosing observed driver exits, so eight workloads require fifteen directories. The terminal writer records its own intended exit. The invoking Bash observes the actual terminal writer exit and records it in the separate validation exit report. Seven R2 directories are already consumed, including the three failed-attempt directories, leaving fifteen within the cumulative 22-directory and 30 MiB budgets. The Owner recovery validation has 1,620 seconds including cleanup and finalization. Both retained failed-startup roots remain in transient accounting. Use the sealed Owner capability procedure before seeking release of the full validation. It qualifies the selected native or libc pidfd backend inside the actual Owner context without running validation profiles. The enclosing driver checks cumulative evidence and private-state usage after sealing the terminal receipt. The exit reporter checks the shared deadline and the disk reserve after cleanup and report synchronization. Only the four exact verified read-only protection mounts may be excluded from inventory counts.

## ADR-P04B3-001 and Amendment 01

The Owner approved minimal Option C for Package 04B.3 I1 R2, the historical
retained-state disposition, and a one-time increase of the R2 managed directory
cap from 22 to 23. Implementation Release 02 permits these nine repository files:

- `scripts/evidence/provenance.py`
- `scripts/evidence/validate_r1.py`
- `scripts/evidence/validate_r2.py`
- `scripts/evidence/run_gate.py`
- `scripts/evidence/verify_outcome.py`
- `tests/evidence/test_evidence.py`
- `docs/EVIDENCE_ENGINEERING_RUNBOOK.md`
- `docs/PACKAGE_04_OPEN_FINDINGS_REGISTER.md`
- `docs/AGENT_ENGINEERING_PROTOCOL.md`

Generate the version-2 candidate policy at clean commit X on
`wip/package-04-reliability`. Freeze that commit through independent acceptance.
The independent reviewer recomputes policy and artifact hashes, compares the
policy identities with Git and candidate bytes at X, and reports the verified
digests. The Owner checks X and supplies the digests from the independent report
to the released invocation. The policy digest authenticates bytes against that
external authorization. Live gates require exact commit, tree, branch, status,
baseline, candidate and tool identities. The worktree and index must be clean.
A sibling commit with the same tree has a different identity.

The Owner invocation passes the policy digest through the wrapper, validation
driver and profile driver to the runner. Direct runner invocations require the
same external authority chain and explicit `--policy` and `--policy-sha256`.
The profile driver checks all profiles before allocating receipts. The runner
checks its executing tool snapshot and selected profile before allocating
evidence, recaptures provenance before dispatch, and verifies continuity after
execution. The verifier binds the runner's 14-element invocation to the
canonical policy path and digest. Historical semantic verification uses the
original receipt's verifier snapshot and original policy digest. Preserve the
predecessor, its failure report, manifests, payloads and unsealed inventories.

The Owner attests absence of `/tmp/citymind-r2-owner.OaPvzIua` and
`/tmp/citymind-r2-owner.KfVxqZTB`. Both require ENOENT. Preserve the historical
16,384 directory bytes and zero file bytes in accounting. The retained root
`/tmp/citymind-r2-capability.y1_m0szn` must remain a real, empty 0700 directory
owned by UID:GID 1000:1000. An access ACL or unapproved xattr fails the check.
The permitted inherited default ACL has the observed base owner, owning-group
and other entries. It governs inheritance, and the empty root's current access
is governed by its mode. Do not populate the root. Charge its actual directory
bytes to transient use, currently 4,096. Include it in Owner-context process
clearance during successor qualification. Restart evidence supports a restart
hypothesis. The exact deletion mechanism remains unresolved.

The current managed inventory is 70 directories, including 63 historical and
seven R2. The separately released successor consumes the eighth starting R2
directory, leaving 15 for validation. The maximum is 86 adjusted, or 90 raw
with four independently verified mounts. Keep the 30 MiB evidence, 500 MiB
transient, 4 MiB safety margin, 3 GiB disk reserve, 8 MiB per file and 1,620-second
validation allocation.

The successor must authenticate its disposition and predecessor supersession
records through the Owner-pinned bundle manifest. Check exclusive destinations,
pure hashes before imports, the pinned policy and exact identity, inventory,
retained roots and process clearance before allocating qualification state.
Record any failure through the exclusive report and preserve state. The Owner
issues separate implementation, test, commit, seal, qualification and
validation releases. Use zero automatic retries.
