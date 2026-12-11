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

A single network receipt also retains enclosing observed driver exits, so eight workloads require fifteen directories. The terminal writer records its own intended exit. The invoking Bash observes the actual terminal writer exit and records it in the separate validation exit report. Use the separately released, sealed Owner capability procedure before seeking release of full validation. It qualifies the selected native or libc pidfd backend inside the actual Owner context without running validation profiles. The enclosing driver checks cumulative evidence and private-state usage after sealing the terminal receipt. The exit reporter checks the shared deadline and the disk reserve after cleanup and report synchronization.

## ADR-P04B3-001 and Consolidated Amendment 02

The Owner approved minimal Option C for Package 04B.3 I1 R2, the historical
retained-state disposition, and an R2 managed directory cap of 23. The total
implementation scope covers these ten repository files.

- `scripts/evidence/build_policy.py`
- `scripts/evidence/provenance.py`
- `scripts/evidence/validate_r1.py`
- `scripts/evidence/validate_r2.py`
- `scripts/evidence/run_gate.py`
- `scripts/evidence/verify_outcome.py`
- `tests/evidence/test_evidence.py`
- `docs/EVIDENCE_ENGINEERING_RUNBOOK.md`
- `docs/PACKAGE_04_OPEN_FINDINGS_REGISTER.md`
- `docs/AGENT_ENGINEERING_PROTOCOL.md`

Release 03 permits edits to these five files.

- `scripts/evidence/build_policy.py`
- `scripts/evidence/validate_r2.py`
- `tests/evidence/test_evidence.py`
- `docs/EVIDENCE_ENGINEERING_RUNBOOK.md`
- `docs/PACKAGE_04_OPEN_FINDINGS_REGISTER.md`

After separate authorization, establish clean commit X on
`wip/package-04-reliability` before generating the version-2 candidate policy.
Freeze X through independent acceptance. Pass a new output path outside the
checkout to the policy builder. Under the separately authorized successor
release, that path may be the policy file in the successor anchor. Keep the
policy external to the runner bundles and receipts it governs (F-07).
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
execution. If identity changes between the pre-allocation check and recapture,
the runner aborts before dispatch and intentionally leaves one unsealed evidence
directory for forensic accounting (F-06). Preserve it and record the failure.
The verifier binds the runner's 14-element invocation to the
canonical policy path and digest. Historical semantic verification uses the
original receipt's verifier snapshot and original policy digest. Preserve the
predecessor, its failure report, manifests, payloads and unsealed inventories.

All three historical roots are now `ABSENT_ATTESTED` under Amendment 02.

- `/tmp/citymind-r2-owner.OaPvzIua`
- `/tmp/citymind-r2-owner.KfVxqZTB`
- `/tmp/citymind-r2-capability.y1_m0szn`

Require exact ENOENT from `lstat` for each root. Reject reappearance, including
empty directories and dangling symlinks, and refuse other inspection errors.
Historical observations record 16,384 directory bytes for the first two
groups and 4,096 for the formerly present capability root. Preserve the
20,480-byte historical total, zero historical file bytes, and all prior
observations and failure records. Current live retained-state use is zero bytes.
Generic `PRESENT_EMPTY_RETAINED` handling still requires a real, empty 0700
directory owned by UID:GID 1000:1000. It permits only the approved default ACL
bytes and rejects access ACLs and unexpected xattrs.

The Codex resume observation at 2026-12-10T15:39:51.050176+00:00 and the
independent Owner observation at 2026-12-10T15:42:36.760083+00:00 ran in different
execution contexts and both recorded ENOENT for all three paths. Boot time,
`/tmp` birth time and the changed mount source support a restart explanation.
The exact cause of the disappearance remains unresolved. Successor qualification
must still check process references, including relevant references to deleted
paths. Neither resume observation constitutes process clearance.

The current managed inventory is 70 directories, including 63 historical and
seven R2. The separately released successor consumes the eighth starting R2
directory, leaving 15 reserved for validation within the cap of 23. The maximum
is 86 adjusted, or 90 raw only with four independently verified read-only
protection mounts. Keep the 30 MiB evidence, 500 MiB
transient, 4 MiB safety margin, 3 GiB disk reserve, 8 MiB per file and 1,620-second
validation allocation.

The successor must authenticate its updated disposition and predecessor supersession
records through the Owner-pinned bundle manifest. Bind the supporting report
digests, including the independent Owner resume state verification. Check exclusive destinations,
pure hashes before imports, the pinned policy and exact identity, inventory,
retained roots and process clearance before allocating qualification state.
Record any failure through the exclusive report and preserve state. The Owner
issues separate implementation, test, commit, seal, qualification and
validation releases. Use zero automatic retries.

## Combined-namespace fixture harness candidate

The C2 candidate is under `scripts/p04_harness/`. It requires an external
Owner-controlled, mode-0600 release descriptor and a digest obtained through
the independent release channel. The Owner verifies the runner digest before
starting the system interpreter. The runner verifies companion code digests
before loading them. The real pytest command uses the approved venv.

The synthetic qualification invocation uses a descriptor with `schema: 1`,
`purpose: qualification`, an expiration, the six code hashes, an exclusive
absolute output directory outside managed evidence, and
`qualification_seconds: 150`. Use it only after the Owner approves that budget.
It records Q1–Q9 observations. The independent Owner record reconciles the
fault-injection and plugin results before issuing a qualifying real fixture
release. A synthetic contract test alone provides no kernel or real fixture
acceptance evidence.

The fixture descriptor uses `purpose: fixtures` and additionally binds
`qualification_receipt`, `qualification_sha256`, `checkout`, `inventory`,
`audit`, `evidence_parent_acl`, `dependencies_sha256`, and the separately pinned
effective pytest configurations at `phases.collection.configuration` and
`phases.execution.configuration`. The external receipt must match the code hashes
and record PASS for Q1 through Q9. A distinct release with
`purpose: configuration` may observe collection only after qualification.
It emits a configuration candidate and cannot permit test execution. Pin
the configuration separately in the executable fixture release. Runtime
collection must agree before the execution phase can start. The execution phase repeats collection inside a
fresh namespace, compares order and configuration, and checks each test phase.

```bash
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/python3 -ISB \
  /workspaces/CityMind/scripts/p04_harness/runner.py \
  --release "$owner_release" --release-sha256 "$owner_release_sha256" qualify
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/python3 -ISB \
  /workspaces/CityMind/scripts/p04_harness/runner.py \
  --release "$owner_fixture_release" --release-sha256 "$owner_fixture_release_sha256" observe
```

Record the actual observer exit externally. Acceptance requires a zero
observer exit, a matching `observer.json` and provisional `guardian.json`,
teardown of both boundaries, endpoint integrity, and successful cleanup.
Each phase retains its raw streams, structured ledger and offline probe.
Treat a missing receipt, a deadline overrun or partial publication as failure.
Keep retained failure state in place for independent disposition.

The byte budget is sampled. Writable backing is the private host-backed
scratch mount. The worker loses setup capabilities and receives standard
input and output descriptors only. The supervisor accounts for attributable
deleted-open regular files and deduplicates inode aliases. Host-level
interference, short-lived unsampled writes and mappings retained after all
file descriptors close remain limitations of the sampled evidence. C2 has no
automatic retry or fallback.

The preparatory integrity scripts remain preserved. Verification observed
audit mtime and ctime of `1796807872693759752` ns and a default ACL on the
managed evidence parent. Qualifying use requires independent disposition of
both values. Preserve the existing evidence and its metadata. The 96 fixture
identities and all frozen predecessor pins still match during read-only
diagnostics. Local package inventory hashes establish observed byte identity;
they require an externally authenticated artifact or dependency pin for
qualification.

## Supply-chain artifact check

Provide an externally reviewed target-specific, fully hashed pip lock and an
approved wheel manifest with `schema: 1`, a `profile`, its `lock_sha256` and a
`packages` map. Key packages by normalized distribution name and record each
selected wheel's `version`, `filename` and `sha256`. Keep acquisition separate
from offline install and verification. Give the verifier the independently
held manifest SHA-256. It checks that each selected wheel is approved by
the lock, that its bytes and embedded name/version match, that its internal
RECORD verifies every payload member, and that the wheelhouse has no extra
artifacts.

```bash
umask 077
python3 -ISB scripts/verify_supply_chain.py \
  --lock "$target_lock" --wheel-manifest "$wheel_manifest" \
  --wheel-manifest-sha256 "$owner_wheel_manifest_sha256" \
  --wheelhouse "$approved_wheels" --sbom "$new_profile_sbom"
```

For verification after installation, repeat with each
`--installed /absolute/site-packages` for the target profile. To bind the
Python SBOM to an image, provide the independently observed OCI manifest
digest with `--image-digest`. This verifier inventories Python distributions
and selected wheels. An image-wide operating-system SBOM and vulnerability
scan remain separate acceptance artifacts. Inspect vulnerability reports and
preserve RISK-001 during local and hosted validation.

### Profile alignment and independent installs

Compile the union of API, dashboard and test inputs first after approval of
the exact compiler and base image. Constrain the two runtime profiles from
the union so shared packages resolve to the same versions. Use the same
verified selected wheel across all installations where a package is shared.
The API input excludes Streamlit and includes the accepted HTTPX 0.29.0 and
HTTPCore 1.0.9 pins. The dashboard input declares the same transport versions.
Use the separate test input only for the test profile.

Check the three profiles together by selecting the test lock and manifest in
the standard verifier command and supplying the two runtime profiles with
`--aligned-profile LOCK MANIFEST PIN`. Each manifest must be independently
pinned and bind its target lock. The alignment check requires each runtime
wheel to appear with the same filename, version and SHA-256 in the test
union. Verify each runtime wheelhouse separately as well.

Use two independently created, empty target environments and install the
same verified profile with pip `--no-index --require-hashes --only-binary=:all:
--no-compile`. Disable Python bytecode writes during verification. For
portable comparisons of generated console scripts, create the two
environments at the same in-container prefix in separate filesystem roots.
Use `--repeated-install ROOT SITE` twice, passing each actual installation root
and its site-packages separately. Verify installed distribution versions,
hash-bearing RECORD members and target path boundaries. The verifier
compares canonical sorted RECORD rows and includes their digest in the
Python SBOM. The verifier's installation-root check requires distinct roots
even if the environments used the same internal prefix.

A local synthetic wheel control proved the verification path in two empty
virtual environments. The test did not resolve CityMind profiles, prove
Gemini absence in an official clean install, or qualify interpreter parity.

### Verified local image construction

#### Authenticate the Debian archive intake

Use the approved signing-key fingerprint, keyring digest and exact InRelease
digest. Obtain the index names and compressed bytes from the same Debian
security snapshot. Select one supported compression per architecture. The
amd64 index is required. Add the all index when needed for complete coverage.

```bash
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/python3 -sEB scripts/verify_debian_snapshot.py \
  --policy requirements/locks/bookworm-runtime-amd64 \
  --keyring "$keyring" --keyring-sha256 "$keyring_pin" --signer "$signing_fingerprint" \
  --inrelease "$inrelease" --inrelease-sha256 "$inrelease_pin" --suite "$signed_suite" \
  --index main/binary-amd64/Packages.xz "$amd64_index" --output "$archive_receipt"
```

By default the signed Release must be valid at verification time. Supply
`--historical-at YYYYMMDDThhmmssZ` only with the Owner-approved reference for
that snapshot. Its Date, signing time and Valid-Until must cover that
reference. Confirm the snapshot and suite choice independently. The receipt
binds all 16 exact versions and architectures to signed pool paths, lengths
and SHA-256 values that also match the source-pinned closure.

For approved wheel or Debian transfer, construct an independently pinned JSON
plan with schema 1 and a `files` list. Each record has `name`, `url`, `size`
and `sha256`. Use the intended staged filename and the exact HTTPS URL from
the approved source. For Debian use the signed pool path from the archive
receipt under the approved snapshot origin. For wheels use the exact locked
wheel digest and matching registry URL and size. An HTTP redirect stops
the run and requires a newly reviewed URL. Run from an owned private
parent with a fresh output leaf.

```bash
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/timeout 1200 \
  /usr/bin/python3 -sEB scripts/acquire_p04_archives.py \
  --plan "$owner_pinned_plan" --plan-sha256 "$plan_pin" --max-bytes "$approved_bytes" \
  --output "$fresh_archive_directory" > "$transfer_receipt"
```

Record the actual exit and keep receipts from failed transfers. Only a
completed run and the subsequent profile or Debian archive verifier grant
archive admission. Keep the 3 GiB reserve and approved staging cap. Verify
wheel publisher provenance separately before using a staged profile.

For one deduplicated wheel depot, pass `--flat-depot` to
`scripts/stage_verified_wheels.py LOCKS DEPOT OUTPUT`. Compare the four
generated wheel manifests against their approved pins before installation.

Stage the reviewed Linux amd64 base as a local OCI layout. Obtain its approved
manifest SHA-256 and exact CPython patch version independently. Stage each
runtime profile outside the checkout with exactly `profile.lock`,
`wheel-manifest.json` and `wheels/`. Verify alignment against the test union
before building. Restrict the staged directories to the approved caller
during verification and build.

```bash
CITYMIND_ACCEPTANCE_REVISION="$approved_commit" \
  bash scripts/build_verified_images.sh --acceptance "$base_layout" "$base_manifest_sha256" \
    "$python_version" "$api_profile" "$api_wheel_manifest_sha256" \
    "$dashboard_profile" "$dashboard_wheel_manifest_sha256" "$debian_archives"
```

Use a clean checkout at the exact approved commit. The builder uses a Git
archive of that commit, authenticates the local base manifest, config and
compressed and uncompressed layers, and supplies explicit local BuildKit
contexts for the base, wheels and archives. For acceptance, first authenticate
the signed Debian repository indexes and recover all 16 pinned archives. Pass
an absolute canonical archive directory owned by the build caller without
group or other write access. The host verifier stages private copies and the
build repeats the hash and package verification before local installation.

The evidence directory under `CITYMIND_BUILD_EVIDENCE_PARENT` or `/tmp`
records the mode, commit, tree, source snapshot digest, authenticated base,
image identities, BuildKit metadata, filesystem ancestry, and smoke results.
Acceptance additionally compares the live all-status dpkg inventory from
each image ID against the closure receipt and the pinned target versions.
Capture the enclosing command, streams and exit in the evidence ledger.
When authorized, run
`bash scripts/ci_verified_image_scan.sh --acceptance "$build_evidence" "$trivy" "$trivy_pin" "$db_directory" "$db_pin" "$db_metadata_pin"`
to capture final OCI identity, image-wide SBOMs and strict vulnerability
scan results. The scanner executable and Trivy DB extracted from the approved
digest-addressed layer must be staged and pinned before invocation. Capture
database freshness and its manifest and layer identity with the result. The
acceptance command uses no online DB or tool acquisition. The separate
dependency audit uses the exact locked profiles.

CI uses `--baseline` without Debian archives for diagnostic builds from the
historical base. Its tags, evidence mode, artifact and scan invocation are
labeled baseline. Acceptance requires the closure, exact revision and
successful image checks plus separate runtime and security gates.

### Reproducing the Package 04 lock and image candidate

The Linux amd64 CPython 3.12.16 profiles are under
`requirements/locks/linux-amd64-cp312/`. The immutable Bookworm base manifest
is `sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d`.
The base bundles pip 25.0.1. Its bootstrap wheel SHA-256 is
`c46efd13b6aa8279f33f2864459c8ce587ea6a1a59ee20de055868d8f7688f7f`.
The runtime stages remove the installer and bundled bootstrap after copying
the verified dependency closure from the builder.

Use uv 0.13.13 at wheel SHA-256
`282acd989aab172885143c209d8ecf3b5cce1d38a8756f243567853039f26dde` to compile
the union and constrain both runtime profiles from that union. The reviewed
resolution used `--python-version 3.12.16`,
`--python-platform x86_64-manylinux_2_36`, `--only-binary=:all:`,
`--generate-hashes`, `--no-header`, `--no-annotate`,
`--exclude-newer 2026-12-10T19:58:00Z` and the official PyPI index.
Verify the selected wheels against the four committed manifests before
installing with pip. Retain the Python distribution and RECORD comparisons
from two fresh installs at the same in-container prefix. Evaluation inputs
remain separate from the API, dashboard, regression and security tooling
profiles.

The I4 regression uses a dedicated test compiler image based on the approved
Bookworm manifest. Download the compiler closure from the signed Debian
archives, compare all package bytes with `test-compiler.sha256`, and install
the closure in a network-disabled build. The compiler layer supplies the
existing native SQLite crash fixtures. Runtime images omit that layer.

The dashboard uses a dedicated named volume for its structured audit records.
Authenticated API smoke verifies both operator and viewer history reads and
anonymous rejection. The synthetic dashboard smoke verifies its private
audit output. Both containers retain read-only roots, capability drops, PID
limits and the smoke network restrictions.

CI uses the four hashed locks and the exact wheel selections, builds images
against the same base, and emits the regression inventory and JUnit results,
OCI digest verification records, image SBOMs and vulnerability results.
The vulnerability gates preserve findings and return failure when findings
are present. RISK-001 and the production release blocker remain open.

The locked regression container uses a dedicated executable tmpfs for the
native crash fixtures. `TMPDIR` and pytest's `--basetemp` both point into
that mount, so replay can verify its synthetic evidence is within temporary
storage and outside the checkout. `/tmp` retains `noexec`. The locked test
profile uses its own temporary virtual environment and the runner removes
that installation when it exits.

The published Debian archive can change after the compiler closure is
frozen. Keep an authenticated copy of the exact `.deb` files for independent
reproduction. If the hosted archive returns different artifacts, the pinned
comparison must fail before building the test compiler image.


### Signed Debian closure integration

Before changing runtime layers, re-acquire the retained closure's exact 16
archives against the matching signed Bookworm APT metadata. Verify the approved
base digest, the signer and signed index chain, all archive digests against
`deb-closure.sha256`, and the declared version and architecture for every
archive. Stage the reviewed package set outside the checkout and prohibit extra
archives. A future verified build step must consume only this local set with
networking disabled, apply it to the common base of both runtime builds, and
verify the complete resulting installed inventory. If installation needs
additional archives, stop and authenticate a complete closure first.

The 51 fixed-version advisory rows in the retained closure are historical
inputs. Rebuild both images, independently scan the resulting immutable
identities, and verify authenticated smoke, OS and Python SBOMs and build
provenance before claiming final image closure.


To select the pinned runtime Debian closure, append the absolute authenticated
archive directory as the eighth argument to the verified build command. It
must contain exactly the 16 archives listed in the committed closure policy.
The build script verifies their bytes and package metadata before calling Docker.
Each selected build applies the closure on the approved base with networking
disabled and compares the resulting installed inventory against the base inventory
with only the 16 pinned upgrades. The seven-argument invocation preserves the
existing baseline build for development and CI. Final runtime closure evidence
requires the explicit eight-argument mode, followed by approved builds, smoke
tests and strict scans. Signed archive acquisition remains a separate input gate.
