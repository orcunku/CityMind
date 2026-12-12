# P04 successor provenance v2

Status is **proposal only**. The historical I1-R2 verifier, pinned branch, procedure builder and receipt formats stay unchanged. A v1 invocation on the successor must still fail. No current launcher accepts v2.

## Review record

An independent reviewer must verify the source-only bundle, restore the named branch in an empty private directory, check full strict Git integrity and compare HEAD, tree, tracked path order, bytes and Git modes to the sealed checkpoint. Check the original I4 manifest against its historical pin. Run the following from the verified revision with two independently supplied digests.

```bash
python3 -ISB scripts/successor_proposal.py "$CHECKPOINT" "$BUNDLE_SHA256" "$SEAL_SHA256"
```

The output records all changes under src and tests since I4. An absent I4 hash means an addition. A changed ordinary test needs explicit semantic review even when collection names match. Ordinary path additions and historical deletions require a new proposal version. Review script, documentation, lock and build changes through the complete source and mode manifests. Verify the detached output digest independently. Never accept pins supplied solely by the executing checkout.

## Activation requirements

A separate Owner decision must bind the exact record digest, reviewer decision, source revision, role-specific runtime inventory, benchmark pins, release identity, intended profile and expiry. Require independent allowlisting of each changed source and test hash. Use a separate versioned successor launcher and verifier. Reject unknown versions, duplicate keys, mixed v1/v2 evidence, stale releases, missing review and replay. No fallback between versions.

Capture and compare authenticated checkout, branch, clean index, actual paths including ignored extras, file contents and modes, interpreter and native inputs, evidence ACLs, historical data, audit state and executable identities before and after each run. Retain the frozen repository as a separate read-only continuity check. Any mismatch invalidates the run. Preserve all v1 supervision, network, redaction, storage and evidence controls.

Require exact 5,054 ordinary identities and separate supplemental tests. Check all 96 ordered managed identities independently from the historical reference. Preserve Q4 and four Q7 timing prerequisites, the single-use 150-second qualification, configuration checks and 1,620-second Full R2. Never promote the proposal or partial evidence to a receipt. Revert by withholding v2 release authority. Historical policy stays available only for its original target.

## Detached review rehearsal

The pure comparison function `review_only` consumes a canonical proposal and a separately pinned canonical JSON review envelope. Its only allowed fields are `schema` (citymind.p04.detached-review.v2), `proposal_sha256`, `execution_sha256`, `issued` and `expires`. Times are integer UTC seconds with an exclusive upper bound. The digest is a review input only. Any grant field fails.

The caller supplies the observed branch, commit and tree, ordered tracked SHA-256 manifest, Git mode manifest, original execution inventory bytes and a newly measured execution inventory. This comparison checks consistency, with no authority to establish the independence of measurements, authenticity of an Owner signature, or single use. A future trusted launcher must independently regenerate those observations, verify filesystem modes and clean state, enforce release freshness and bind the external approval before any activation. A successful comparison always returns authorized=false. V1 remains unchanged.
