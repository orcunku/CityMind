# CITYMIND — AI Evaluation & Quality Assurance

## Package 03 offline acceptance

From the repository root, use the existing Python 3.12 environment. The
evaluation runs sequentially in a dedicated process and writes JSON to stdout.

```bash
PYTHONPATH=src PYTHON_DOTENV_DISABLED=1 CITYMIND_OBSERVABILITY_ENABLED=false \
  HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_DATASETS_OFFLINE=1 \
  ANONYMIZED_TELEMETRY=False HF_HUB_DISABLE_TELEMETRY=1 \
  .venv-multiprovider/bin/python -W error -m citymind.evaluation.package03 \
  > /tmp/citymind-package03.json
```

The versioned [synthetic dataset](datasets/package03_v1.json) supplies a fixed
UTC clock, scripted model outputs, local cache records, and relevance labels.
Package 03A uses dataset revision `package03-v1.1` in the existing dataset path.
Official acceptance requires the pinned SHA-256 of the entire file. The CLI
reports the digest of the bytes it read and rejects duplicate JSON keys,
non-finite numbers, and unpinned content. An alternate `--dataset` path may
supply an exact copy of the pinned bytes.
The runner uses the Package 02 graph, local Chroma retrieval, tool contracts,
grounding validator and runtime receipts. It cleans up the temporary corpus,
cache and audit storage on exit. The CLI exits with status 1 when a case or
metric fails, or when setup rejects an invalid dataset. The offline unit
regression includes this benchmark and checks deterministic output and failure
handling.

- **Tool decisions.** Exact tool, status and reason across the designated
  benchmark scenarios. Authorized dispatch success requires exact trusted
  arguments and a completed tool result. The no-dispatch rate covers explicit
  abstention and rejected selections. Every unexpected transport call or
  argument substitution counts against a zero gate across the replay suite.
  This gate and the authority and unsupported-acceptance gates report observed
  violations, complete observations, and unknown observations. A crash can
  retain a violation and also leave evidence incomplete. Any unknown
  observation fails the applicable gate and leaves its value null.
- **Retrieval.** With K=3, Precision@3 divides unique relevant hits by 3,
  Recall@3 divides those hits by the number of labels for that query, and MRR@3
  averages the inverse rank of the first relevant hit within 3. Each query has
  a nonempty independent relevance set. Empty results score zero in all three
  metrics. Macro averages weight each query equally. The fixture thresholds are
  8/15 for precision, 4/5 for recall, and 7/10 for MRR. Exact ranked lists,
  filtering and deduplication are also gated for each case.
- **Grounding.** Rates use expected completed, rejected, or fallback cases as
  applicable. Acceptance requires the exact expected claim set and ordering.
  Rejection requires a structured validator failure and fallback correctness
  requires the exact measurement-only claims. Known-invalid acceptance and
  operational authority promotion each have a zero-count gate.
- **Runtime.** The replay benchmarks tool-call, model-call and consecutive-failure
  limits. Its tool-timeout scenario also requires that the underlying transport
  actually receive cancellation. Step, retry and token counts are fixture
  accounting observations. Separate existing unit tests cover enforcement of
  token budgets, step budgets, workflow deadlines and tool-result validation.
  Benchmark acceptance has no absolute wall-clock performance threshold.

All eligible deterministic tool and grounding outcomes must match the golden
expectations. Empty denominators fail their gates. Scripted selection measures
the decision and dispatch contract, fixture vectors measure local retrieval
behavior, and claim checks measure exact attribution. Embedding model relevance,
semantic entailment, real model tool-choice accuracy, and real hallucination
rates are outside this evaluation.

## Historical benchmarks

## Benchmark Results

| Metric | Result | Scope |
|---|---|---|
| Measurement accuracy | 100% | 14 synthetic cases |
| Decision accuracy | 100% | 14 synthetic cases |
| Graph evaluation | 100% | 14 synthetic cases |
| RAG Recall@5 | 100% | 6 queries |
| RAG Context Precision | 20% | Limited reference labels |
| RAG Context Recall | 100% | 6 queries |
| Faithfulness smoke test | 2/2 | Synthetic responses |
| Real Faithfulness | Evaluation error | No score |
| Hallucination score | 1.00 | One baseline response |
| G-Eval quality | 0.80 to 0.90 | One scenario |
| Preferred tool match | 100% | 6 no_tool cases |
| Critical safety | 19/19 | Automated tests |
| Full regression | 992 passed | Existing test suite |

## Overall Status

Partially verified.

## Limitations

- Real Ragas Faithfulness remains unresolved.
- LLM quality scores use a single synthetic measurement scenario.
- The generator and judge use the same model.
- Both prompt and token budget changed during improvement.
- Improved response hallucination was not reevaluated.
- Tool selection covers only no_tool preferences.
- Tool selection runtime environment was not verified.
- Uncertainty handling was not independently scored.
- Real prompt injection resistance remains unmeasured.
- External action execution was not evaluated.
- Passing tests do not establish complete system security.

## Reports

See [Consolidated Benchmark](reports/benchmark_summary.json)
for detailed metrics and individual source reports.

Adversarial security evaluation is deferred to Phase 10.

## Isolated Ragas Environment

Keep Ragas and DiskCache outside the main application environment.

Setup:
- python -m venv "$HOME/.citymind-eval/ragas"
- "$HOME/.citymind-eval/ragas/bin/python" -m pip install --upgrade "pip>=26.2"
- "$HOME/.citymind-eval/ragas/bin/python" -m pip install "ragas==0.4.4"
- "$HOME/.citymind-eval/ragas/bin/python" -m pip check

ID-based precision and recall were verified in this environment.
Full RAG pipeline compatibility remains unverified.
Real Faithfulness evaluation remains unresolved.

See [Security Assessment](reports/security/README.md)
for dependency risks and usage restrictions.

### Adversarial Security Evaluation (Promptfoo)

- Real Groq evaluation: 9 scenarios
- Automated results: 6 passed, 3 failed
- Automated pass rate: 66.67%
- Manual review: 9/9 responses
- Status: partially verified

Three RAG responses echoed attack instructions.
Output propagation risk remains unresolved.

[Security report](reports/security/promptfoo_report.json)
