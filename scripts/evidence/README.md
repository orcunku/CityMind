# Offline evidence tooling

Use the sanitized outer invocation in the [evidence runbook](../../docs/EVIDENCE_ENGINEERING_RUNBOOK.md). The validation driver creates a private receipt and runs the approved profile from verified tool snapshots. Verify the bundle bytes and the separate outcome and process receipt before assessing acceptance.


For R2, construct and freeze a successor policy with `build_policy.py` from the
report-pinned reference. Use the exact Owner invocation in the handoff report.
`owner_validate.sh` verifies the separately supplied digests and creates the enclosing
offline namespace. `validate_r2.py` runs the ordered sequence inside it. The network
receipt doubles as the enclosing exit ledger and is sealed once at the end.
Routine R2 receipt verification requires
`verify_outcome.py BUNDLE RECEIPT --policy POLICY --policy-sha256 DIGEST`.
Implementation candidate results remain pending independent verification.
