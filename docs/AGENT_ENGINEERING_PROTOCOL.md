# CityMind agent engineering protocol

## Roles and authority

| Role | Terminal | Responsibility |
|---|---|---|
| Project Owner | Terminal 1 | Final authority. Explicitly approves material changes and Git operations. |
| ChatGPT | Technical Lead | Owns architecture, task design, acceptance criteria and evidence evaluation. |
| Codex | Terminal 2 | Implements, tests and documents within approved scope. |
| Claude Code | Terminal 3 | Performs independent audit, security review and verification. |

Keep implementation and independent audit separate. Each agent must stay within the approved task scope and obtain approval before expanding it. Commits and pushes require explicit Project Owner approval and must never happen automatically. Obtain appropriate approval before dependency changes, live API calls or cloud provisioning.

## Mandatory Markdown reporting

Every Codex and Claude Code task must produce a complete Markdown report under `/workspaces/CityMind/.local-reports/`, including blocked tasks. Use a descriptive task-specific filename of the form `CityMind_Package_[PACKAGE]_[TASK]_[REPORT_TYPE].md`.

Every report must contain:

1. Task identity and scope.
2. Executive summary.
3. Initial repository state.
4. Reviewed or modified files.
5. Implementation or audit details.
6. Executed commands.
7. Test and validation results.
8. Evidence locations and checksums.
9. Findings, limitations and blockers.
10. Final repository state.
11. Final verdict.
12. Recommended next action.

Verify the saved file exists and read its contents. Measure its actual line count and SHA-256 after all edits. Print the following fields with actual values only after verification.

```text
REPORT_STATUS: SAVED
REPORT_PATH: <absolute path>
REPORT_LINES: <actual line count>
REPORT_SHA256: <actual SHA-256>
FINAL_VERDICT: <actual verdict>
TRACKED_WORKTREE: <actual result>
```

The Project Owner opens the Markdown file in VS Code, selects the complete contents with Ctrl+A, copies with Ctrl+C and pastes into the Technical Lead conversation with Ctrl+V.

## Mandatory acceptance evidence

Before executing acceptance tests:

1. Set `umask 077` and create a unique private evidence directory. Keep transient test state separate from persistent evidence.
2. Preserve the exact executable runner script before execution and record its SHA-256.
3. Set up records for the working directory, exact commands with sanitized environment values, stdout, stderr and actual exit codes. Preserve benchmark producer and validator commands separately.
4. Set up and verify kernel network isolation for offline validation, allowing loopback only when the approved test needs it.
5. Exclude credentials, secrets, private environment dumps and unrelated temporary state from retained evidence.

During execution, capture the planned records and record actual results. After execution, generate and verify an evidence manifest. Preserve original artifacts without overwriting them. Record missing historical evidence explicitly as missing. Never present reconstructed scripts as original execution evidence.

## Applying this protocol

The Project Owner should reference `docs/AGENT_ENGINEERING_PROTOCOL.md` in each future Codex and Claude Code task prompt and require the agent to read it, follow the applicable evidence steps and deliver the Markdown report. State the task-specific scope, approvals and exceptions in that prompt. Adoption depends on those session instructions and the Owner's review.

## Markdown Report Delivery Protocol

Specify the exact absolute report path under `/workspaces/CityMind/.local-reports/` before execution. Use Markdown, save with mode 0600, and verify the saved content and metadata. Claude Code saves preliminary and final independent audit reports separately. Preserve prior reports and evidence.

Include the actual line count, SHA-256, permissions and verdict in the delivery footer along with the required reporting fields above. If plan mode prevents writing, report `REPORT_BLOCKED_BY_PLAN_MODE` and name the required path. Explicitly record missing evidence, actual blockers and unexecuted checks. Fabricated results and silent report omission are prohibited.

End assignments with an explicit end-of-assignment marker. Verify receipt through that marker before executing. Stop on a truncated assignment and identify the missing marker.

## Procedure anchors and process receipts

Pin the reviewed procedure via a separately held policy digest before any qualifying run. Identify implementation candidate policies as such and record the independent review separately. Preserve observed child exits and intended writer exits as distinct fields. The terminal receipt writer can attest only to exits it observed. Record historical and operational deviations without altering the original authorization.

## Sequential Option C releases and Markdown Report Handoff Protocol

The Technical Lead defines the scope and releases work in sequence. Codex
implements within the Owner-approved allowlist. Claude Code performs the
independent security and evidence review. Antigravity advises independently on
architecture, logic and threats. The Technical Lead evaluates the evidence and
the Project Owner authorizes the checkpoint and release.

Require separate releases for implementation, test execution, Git commit,
successor sealing, qualification and validation. Freeze the final clean commit
X through independent acceptance. The independent reviewer verifies the exact
commit and artifacts and recomputes release digests. The Owner obtains those
digests from the independent Markdown report and supplies them out of band to
the released invocation. Use zero automatic retries. Preserve state on failure
and record the blocker before requesting a new release.

Use an exclusive task-specific Markdown report for each handoff. Record the
assignment, allowed changes, exact identities, commands with observed exit
statuses, remaining gates and verdict. The Owner transfers the complete report
through the Markdown Report Delivery Protocol. Preserve earlier reports and
use a new destination for every release.
