# CITYMIND Enterprise AI — Package 04A WIP Handover

Date: 2026-12-08

Status: WORK IN PROGRESS — NOT A FINAL CHECKPOINT

## Baseline

- Branch: wip/package-04-reliability
- Package 03 checkpoint:
  03bff128c5b565ba444c03f4b86383865f5f55d6
- Source/test manifest:
  4eddf566805235e4ec8522200a55d16150c183f18eacd8eada1a6902eceb26d2

## Completed work

- Packages 01, 02 and 03 closed.
- P04.0 technical inventory accepted.
- P04A.1 runtime reliability implemented.
- P04A.2 durable idempotency implemented.
- Combined independent audit completed.
- P04A-R1 audit remediation implemented.
- Owner targeted regression: 621 passed.
- Two fresh owner benchmarks: 46/46, byte-identical.
- Independent focused re-audit completed.
- Audit verdict: APPROVED_WITH_EXECUTION_GATES.

## Independent re-audit evidence

- No known unresolved P0, P1 or P2 findings.
- Original findings: 5 closed, 1 closed with limitation,
  1 open P3.
- 467 independent process-kill recovery points passed.
- 7 packaged physical commit crash cases passed.
- 48 multiprocess contention rounds converged.
- 1500 selector race iterations without observed errors.
- 468 HTTP comparison cases without mismatches.
- 12854 validator mutations:
  12841 rejected, 13 accepted within token contract.
- Independent fresh benchmark matched historical digest.
- Independent first regression: 620 passed, 1 failed.
- Three later combined runs: 621 passed each.
- Flaky selector test remains unresolved.

## Benchmark SHA-256

ccb04ce6a3eb7f61c38cd66a69c3c0b5bc45837ee0c69ed9e37019f810b17380

## Resume here: P04A-R2

1. Fix F-04 (P3):
   Protect linked history rows against INSERT OR REPLACE
   and UPDATE OR REPLACE targeting the sequence primary key,
   including when foreign keys are disabled.

2. Fix N-01 (P3):
   Retain a strong task reference in
   test_selector_queued_cancellation_revokes_late_start.
   Verify ten consecutive quiet-mode runtime group runs.

3. Fix N-02 (P3):
   Restore OpenAPI summary to "Run Investigation".
   Add an explicit compatibility assertion.

4. Run focused owner validation.
5. Obtain focused independent closure verification.
6. Run full offline owner regression.
7. Verify fresh benchmark acceptance and historical digest.
8. Obtain Technical Lead P04A final acceptance.
9. Continue with P04B, then P04C.
10. Create final Package 04 checkpoint only after all gates.

## Operational limitations

- Keyed idempotency remains disabled by default.
- Do not activate or provision operational database pairs.
- Process-crash evidence is not power-loss durability proof.
- Coordinated two-database backup and restore required.
- MCP cleanup contract covers supported direct children.
- Pre-R1 database pairs require maintenance before activation.
- Full final regression and hosted CI verification pending.

## Project rules

- ChatGPT: Technical Lead.
- Codex CLI: Implementation Engineer.
- Claude Code: Independent Auditor.
- Human user: Project Owner.
- No additional paid services or live provider calls.
- No unauthorized commit, push, merge or tag.
- Physical Markdown agent reports only.
- No JSONL conversation exports.
- This commit is an emergency WIP backup, not release approval.
